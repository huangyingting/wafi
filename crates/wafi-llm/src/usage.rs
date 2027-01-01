//! What each caller has used (`GET /v1/usage`): requests, tokens and
//! requests in flight, in the current minute, day and month (UTC). Counted
//! in memory as requests go; with `[security.redis]`, a background task adds
//! the counts to Redis every second, so that gateways sharing it report the
//! same totals. Without Redis, or while it cannot be reached, a gateway
//! reports what it counted itself.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use wafi_common::future::join_all;
use wafi_common::json;
use wafi_common::json::{Map, Value};
use wafi_common::sharded::ShardedMap;
use wafi_core::redis::Value as Reply;
use wafi_core::security::shared::{Shared, attempt};

/// How often counts are added to Redis, and how long a reading of it is
/// reused.
pub const FLUSH_EVERY: Duration = Duration::from_secs(1);
/// A gateway's in-flight count not refreshed for this long is of one gone.
const INFLIGHT_STALE_SECS: u64 = 10;
const PARALLEL_FLUSHES: usize = 64;

/// Adds a gateway's counts once per sequence number (so a batch whose reply
/// was lost can be sent again) and sets its requests in flight.
/// KEYS: applied sequences, in flight, then one hash per window.
/// ARGV: gateway, sequence (0: no counts), in flight, now, then per window
/// its time to live, the number of fields, and each field and increment.
const FLUSH: &str = "local apply = tonumber(ARGV[2]) > 0 \
       and tonumber(redis.call('HGET', KEYS[1], ARGV[1]) or '0') < tonumber(ARGV[2]) \
     local i = 5 \
     for k = 3, #KEYS do \
       local ttl, n = ARGV[i], tonumber(ARGV[i + 1]) \
       i = i + 2 \
       for _ = 1, n do \
         if apply then redis.call('HINCRBY', KEYS[k], ARGV[i], ARGV[i + 1]) end \
         i = i + 2 \
       end \
       if apply then redis.call('EXPIRE', KEYS[k], ttl) end \
     end \
     if apply then \
       redis.call('HSET', KEYS[1], ARGV[1], ARGV[2]) \
       redis.call('EXPIRE', KEYS[1], 86400) \
     end \
     if tonumber(ARGV[3]) > 0 then \
       redis.call('HSET', KEYS[2], ARGV[1], ARGV[3] .. ' ' .. ARGV[4]) \
       redis.call('EXPIRE', KEYS[2], 60) \
     else \
       redis.call('HDEL', KEYS[2], ARGV[1]) \
     end \
     return 1";

/// The last sequence applied for a gateway, the in-flight counts, and each
/// window's hash. KEYS: applied sequences, in flight, windows; ARGV:
/// gateway.
const READ: &str = "local out = {redis.call('HGET', KEYS[1], ARGV[1]) or '0'} \
     for k = 2, #KEYS do out[k] = redis.call('HGETALL', KEYS[k]) end \
     return out";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Period {
    Minute,
    Day,
    Month,
}

impl Period {
    const ALL: [Period; 3] = [Period::Minute, Period::Day, Period::Month];

    fn name(self) -> &'static str {
        match self {
            Period::Minute => "minute",
            Period::Day => "day",
            Period::Month => "month",
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Period::Minute => "m",
            Period::Day => "d",
            Period::Month => "mo",
        }
    }

    /// How long a window's counts are kept, in Redis and unsent.
    fn keep_secs(self) -> u64 {
        match self {
            Period::Minute => 180,
            Period::Day => 2 * 86_400,
            Period::Month => 62 * 86_400,
        }
    }

    /// When the window holding `now` began (Unix seconds, UTC).
    fn start(self, now: u64) -> u64 {
        match self {
            Period::Minute => now - now % 60,
            Period::Day => now - now % 86_400,
            Period::Month => {
                let days = now / 86_400;
                let (_, _, day) = wafi_common::logging::civil(days as i64);
                (days - (day as u64 - 1)) * 86_400
            }
        }
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Totals {
    requests: u64,
    prompt_tokens: u64,
    completion_tokens: u64,
    /// In millionths of the price table's currency unit.
    cost_micros: u64,
    /// Requests answered from `[llm_cache]`.
    cached_requests: u64,
}

const FIELDS: [&str; 5] = [
    "requests",
    "prompt_tokens",
    "completion_tokens",
    "cost_micros",
    "cached_requests",
];

impl Totals {
    fn values(&self) -> [u64; 5] {
        [
            self.requests,
            self.prompt_tokens,
            self.completion_tokens,
            self.cost_micros,
            self.cached_requests,
        ]
    }

    fn add(&mut self, other: Totals) {
        self.requests = self.requests.saturating_add(other.requests);
        self.prompt_tokens = self.prompt_tokens.saturating_add(other.prompt_tokens);
        self.completion_tokens = self
            .completion_tokens
            .saturating_add(other.completion_tokens);
        self.cost_micros = self.cost_micros.saturating_add(other.cost_micros);
        self.cached_requests = self.cached_requests.saturating_add(other.cached_requests);
    }

    fn json(&self) -> Map {
        let mut map = Map::new();
        for (name, value) in FIELDS.iter().zip(self.values()).take(3) {
            map.insert((*name).into(), json!(value));
        }
        map.insert("cost".into(), json!(self.cost_micros as f64 / 1e6));
        map.insert("cached_requests".into(), json!(self.cached_requests));
        map.insert(
            "total_tokens".into(),
            json!(self.prompt_tokens.saturating_add(self.completion_tokens)),
        );
        map
    }
}

/// One window's counts by model.
type Models = BTreeMap<String, Totals>;
/// Counts by window: its period and start.
type Windows = BTreeMap<(Period, u64), Models>;

fn add(models: &mut Models, model: &str, totals: Totals) {
    match models.get_mut(model) {
        Some(found) => found.add(totals),
        None => {
            models.insert(model.to_string(), totals);
        }
    }
}

/// A window's counts from its Redis hash, fields `<counter>/<model>`.
fn from_fields(fields: HashMap<String, String>) -> Models {
    let mut models = Models::new();
    for (field, value) in fields {
        let Some((counter, model)) = field.split_once('/') else {
            continue;
        };
        let Ok(value) = value.parse::<u64>() else {
            continue;
        };
        let totals = models.entry(model.to_string()).or_default();
        match counter {
            "requests" => totals.requests = value,
            "prompt_tokens" => totals.prompt_tokens = value,
            "completion_tokens" => totals.completion_tokens = value,
            "cost_micros" => totals.cost_micros = value,
            "cached_requests" => totals.cached_requests = value,
            _ => {}
        }
    }
    models
}

/// What Redis held for a caller.
struct SharedView {
    /// The last of this gateway's batches it had.
    applied: u64,
    /// Requests in flight on the other gateways.
    others_in_flight: u64,
    windows: Windows,
}

#[derive(Default)]
struct State {
    /// This gateway's counts, current windows.
    own: Windows,
    /// Not yet sent to Redis.
    pending: Windows,
    /// Sent and not acknowledged, under its sequence number.
    sending: Option<(u64, Arc<Windows>)>,
    seq: u64,
    /// The requests in flight last written to Redis.
    told_in_flight: u64,
    cached: Option<(Instant, Arc<SharedView>)>,
}

#[derive(Default)]
struct Account {
    in_flight: AtomicU64,
    state: Mutex<State>,
}

impl Account {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn record(&self, model: &str, totals: Totals, shared: bool, now: u64) {
        let mut state = self.lock();
        let State { own, pending, .. } = &mut *state;
        for period in Period::ALL {
            let start = period.start(now);
            own.retain(|&(p, s), _| p != period || s == start);
            add(own.entry((period, start)).or_default(), model, totals);
            if shared {
                add(pending.entry((period, start)).or_default(), model, totals);
            }
        }
    }
}

/// A request counted as in flight until dropped.
pub struct Tracked {
    account: Arc<Account>,
    model: String,
    shared: bool,
}

impl Tracked {
    /// Count the tokens the request used.
    pub fn tokens(&self, prompt_tokens: u64, completion_tokens: u64) {
        let totals = Totals {
            requests: 0,
            prompt_tokens,
            completion_tokens,
            ..Totals::default()
        };
        self.account
            .record(&self.model, totals, self.shared, unix_now());
    }

    /// Count the request as answered from the cache.
    pub fn cached(&self) {
        let totals = Totals {
            cached_requests: 1,
            ..Totals::default()
        };
        self.account
            .record(&self.model, totals, self.shared, unix_now());
    }

    /// Count what the request cost.
    pub fn cost(&self, cost_micros: u64) {
        let totals = Totals {
            cost_micros,
            ..Totals::default()
        };
        self.account
            .record(&self.model, totals, self.shared, unix_now());
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.account.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

fn unix_now() -> u64 {
    wafi_common::util::unix_now() as u64
}

/// Every caller's counts.
pub struct Ledger {
    accounts: ShardedMap<String, Arc<Account>>,
    shared: Option<Arc<Shared>>,
    /// This process's name among the gateways sharing Redis.
    instance: String,
    started: u64,
}

impl Ledger {
    pub fn new(shared: Option<Arc<Shared>>) -> Self {
        Self {
            accounts: ShardedMap::new(),
            shared,
            instance: format!("{:016x}", wafi_common::rand::u64(..)),
            started: unix_now(),
        }
    }

    pub fn is_shared(&self) -> bool {
        self.shared.is_some()
    }

    fn account(&self, caller: &str) -> Arc<Account> {
        if let Some(account) = self.accounts.get(caller) {
            return account.clone();
        }
        self.accounts
            .entry(caller.to_string())
            .or_default()
            .value()
            .clone()
    }

    /// Count an admitted request of `caller` for `model`, in flight until
    /// the result is dropped.
    pub fn start(&self, caller: &str, model: &str) -> Tracked {
        let account = self.account(caller);
        account.in_flight.fetch_add(1, Ordering::Relaxed);
        let totals = Totals {
            requests: 1,
            ..Totals::default()
        };
        account.record(model, totals, self.is_shared(), unix_now());
        Tracked {
            account,
            model: model.to_string(),
            shared: self.is_shared(),
        }
    }

    /// `caller`'s usage: `concurrency`, `usage` by window, and `source`
    /// (`shared`: all gateways sharing Redis; `local`: this one, since
    /// `since`).
    pub async fn report(&self, caller: &str) -> Map {
        let account = self.account(caller);
        let now = unix_now();
        let view = match &self.shared {
            Some(shared) => self.read(shared, caller, &account, now).await,
            None => None,
        };
        let mut windows = Map::new();
        let in_flight = account.in_flight.load(Ordering::Relaxed);
        let state = account.lock();
        for period in Period::ALL {
            let key = (period, period.start(now));
            let models = match &view {
                Some(view) => {
                    let mut models = view.windows.get(&key).cloned().unwrap_or_default();
                    let unsent = state
                        .sending
                        .as_ref()
                        .filter(|(seq, _)| *seq > view.applied)
                        .and_then(|(_, sending)| sending.get(&key));
                    for counts in [unsent, state.pending.get(&key)].into_iter().flatten() {
                        for (model, totals) in counts {
                            add(&mut models, model, *totals);
                        }
                    }
                    models
                }
                None => state.own.get(&key).cloned().unwrap_or_default(),
            };
            let mut total = Totals::default();
            let mut by_model = Map::new();
            for (model, totals) in models {
                total.add(totals);
                by_model.insert(model, Value::Object(totals.json()));
            }
            let mut window = total.json();
            window.insert("since".into(), json!(key.1));
            window.insert("models".into(), Value::Object(by_model));
            windows.insert(period.name().into(), Value::Object(window));
        }
        drop(state);
        let mut report = Map::new();
        let others = view.as_ref().map_or(0, |v| v.others_in_flight);
        report.insert(
            "concurrency".into(),
            json!(in_flight.saturating_add(others)),
        );
        report.insert("usage".into(), Value::Object(windows));
        if view.is_some() {
            report.insert("source".into(), json!("shared"));
        } else {
            report.insert("source".into(), json!("local"));
            report.insert("since".into(), json!(self.started));
            if self.is_shared() {
                report.insert("shared_unavailable".into(), json!(true));
            }
        }
        report
    }

    fn keys(&self, shared: &Shared, caller: &str) -> [String; 2] {
        [
            shared.key_for(&format!("llm:usage:{caller}:seq")),
            shared.key_for(&format!("llm:inflight:{caller}")),
        ]
    }

    fn window_key(shared: &Shared, caller: &str, period: Period, start: u64) -> String {
        shared.key_for(&format!("llm:usage:{caller}:{}:{start}", period.tag()))
    }

    /// What Redis holds for `caller`, read at most once a second; `None`
    /// when it cannot be read.
    async fn read(
        &self,
        shared: &Shared,
        caller: &str,
        account: &Account,
        now: u64,
    ) -> Option<Arc<SharedView>> {
        if let Some((at, view)) = &account.lock().cached
            && at.elapsed() < FLUSH_EVERY
        {
            return Some(view.clone());
        }
        let mut keys = self.keys(shared, caller).to_vec();
        let windows = Period::ALL.map(|p| (p, p.start(now)));
        keys.extend(
            windows
                .iter()
                .map(|&(p, start)| Self::window_key(shared, caller, p, start)),
        );
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        let view = attempt(shared, "llm usage", async {
            let conn = shared.conn().await?;
            let reply = conn.eval(READ, &keys, &[&self.instance]).await?;
            let Reply::Array(items) = reply else {
                anyhow::bail!("unexpected reply");
            };
            let mut items = items.into_iter();
            let mut next = || items.next().ok_or_else(|| anyhow::anyhow!("short reply"));
            let applied = next()?.text()?.unwrap_or_default().parse().unwrap_or(0);
            let others_in_flight = next()?
                .map()?
                .into_iter()
                .filter(|(gateway, _)| *gateway != self.instance)
                .filter_map(|(_, value)| {
                    let (count, at) = value.split_once(' ')?;
                    let at: u64 = at.parse().ok()?;
                    (at.saturating_add(INFLIGHT_STALE_SECS) >= now)
                        .then(|| count.parse::<u64>().ok())?
                })
                .fold(0u64, u64::saturating_add);
            let mut counts = Windows::new();
            for key in windows {
                counts.insert(key, from_fields(next()?.map()?));
            }
            Ok(Arc::new(SharedView {
                applied,
                others_in_flight,
                windows: counts,
            }))
        })
        .await?;
        account.lock().cached = Some((Instant::now(), view.clone()));
        Some(view)
    }

    /// Add to Redis what is not yet there, and the requests in flight.
    pub async fn flush(&self) {
        let Some(shared) = &self.shared else {
            return;
        };
        let due: Vec<(String, Arc<Account>)> = self
            .accounts
            .iter()
            .filter(|entry| {
                let account = entry.value();
                let state = account.lock();
                !state.pending.is_empty()
                    || state.sending.is_some()
                    || state.told_in_flight > 0
                    || account.in_flight.load(Ordering::Relaxed) > 0
            })
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect();
        for batch in due.chunks(PARALLEL_FLUSHES) {
            let sent = join_all(
                batch
                    .iter()
                    .map(|(caller, account)| self.flush_one(shared, caller, account)),
            )
            .await;
            // Redis is not answering: the rest waits for the next tick.
            if sent.contains(&false) {
                break;
            }
        }
    }

    async fn flush_one(&self, shared: &Shared, caller: &str, account: &Account) -> bool {
        let now = unix_now();
        let in_flight = account.in_flight.load(Ordering::Relaxed);
        let sending = {
            let mut state = account.lock();
            let live = |&(p, start): &(Period, u64), _: &mut Models| start + p.keep_secs() > now;
            state.pending.retain(live);
            if state.sending.is_none() && !state.pending.is_empty() {
                state.seq += 1;
                let windows = std::mem::take(&mut state.pending);
                state.sending = Some((state.seq, Arc::new(windows)));
            }
            state.sending.clone()
        };
        let [seq_key, in_flight_key] = self.keys(shared, caller);
        let mut keys = vec![seq_key, in_flight_key];
        let seq = sending.as_ref().map_or(0, |(seq, _)| *seq);
        let mut args = vec![
            self.instance.clone(),
            seq.to_string(),
            in_flight.to_string(),
            now.to_string(),
        ];
        for ((period, start), models) in sending.iter().flat_map(|(_, w)| w.iter()) {
            keys.push(Self::window_key(shared, caller, *period, *start));
            let fields: Vec<(String, u64)> = models
                .iter()
                .flat_map(|(model, totals)| {
                    FIELDS
                        .iter()
                        .zip(totals.values())
                        .filter(|(_, value)| *value > 0)
                        .map(move |(name, value)| (format!("{name}/{model}"), value))
                })
                .collect();
            args.push(period.keep_secs().to_string());
            args.push(fields.len().to_string());
            for (field, value) in fields {
                args.push(field);
                args.push(value.to_string());
            }
        }
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let sent = attempt(shared, "llm usage", async {
            let conn = shared.conn().await?;
            conn.eval(FLUSH, &keys, &args).await.map(drop)
        })
        .await
        .is_some();
        if sent {
            let mut state = account.lock();
            state.told_in_flight = in_flight;
            if state.sending.as_ref().is_some_and(|(s, _)| *s == seq) {
                state.sending = None;
                state.cached = None;
            }
        }
        sent
    }
}

/// Add each gateway's counts to Redis until the extension is gone.
pub(crate) async fn flush_loop(llm: Weak<crate::Llm>) {
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Some(llm) = llm.upgrade() else { return };
        llm.ledger.flush().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_start_at_their_utc_boundaries() {
        // 2026-03-05T14:07:09Z
        let now = 1_772_719_629;
        assert_eq!(Period::Minute.start(now), 1_772_719_620);
        assert_eq!(Period::Day.start(now), 1_772_668_800);
        assert_eq!(Period::Month.start(now), 1_772_323_200);
    }

    #[tokio::test]
    async fn counts_requests_tokens_and_concurrency_by_caller_and_model() {
        let ledger = Ledger::new(None);
        let first = ledger.start("k_a", "m1");
        let second = ledger.start("k_a", "org/m2");
        ledger.start("k_b", "m1").tokens(100, 100);
        first.tokens(3, 4);
        drop(first);
        let report = Value::Object(ledger.report("k_a").await);
        assert_eq!(report["concurrency"], 1);
        assert_eq!(report["source"], "local");
        assert!(report.get("shared_unavailable").is_none());
        let day = &report["usage"]["day"];
        assert_eq!(day["requests"], 2);
        assert_eq!(day["total_tokens"], 7);
        assert_eq!(day["models"]["m1"]["prompt_tokens"], 3);
        assert_eq!(day["models"]["org/m2"]["requests"], 1);
        drop(second);
        let report = Value::Object(ledger.report("k_c").await);
        assert_eq!(report["concurrency"], 0);
        assert_eq!(report["usage"]["month"]["requests"], 0);
    }

    #[test]
    fn redis_fields_split_at_the_first_slash() {
        let fields = [("requests/org/m", "2"), ("completion_tokens/org/m", "9")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let models = from_fields(fields);
        assert_eq!(models["org/m"].requests, 2);
        assert_eq!(models["org/m"].completion_tokens, 9);
    }
}
