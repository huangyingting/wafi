//! The WAF's persistent collections (IP, SESSION, USER, GLOBAL, RESOURCE)
//! shared through Redis, so rules that count across requests see a client's
//! whole traffic behind several gateways.
//!
//! Rules read and write the instance's own records; no request waits on
//! Redis. Every `collections_sync_ms` what changed is applied to the shared
//! record (one hash, by an atomic script) and its values read back. A record
//! read and not fetched for a second is fetched too. So instances agree
//! within about that interval, a key an instance first meets is judged on
//! its own record until the read returns, and while Redis is unavailable
//! each instance counts alone and sends its changes once it can.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use wafi_modsec::engine::persistent::{
    Change, CollectionStore, MAX_VARIABLES, Outgoing, SharedVariable,
};

use super::shared::{self, Shared};
use crate::redis::Value;

/// Records sent at once.
const BATCH: usize = 256;
/// A record read this long after it was last fetched is fetched again (or
/// after one sync interval, if longer).
const REFRESH: Duration = Duration::from_secs(1);
/// How long to wait after a failure.
const BACKOFF: Duration = Duration::from_secs(1);

/// Apply a batch of changes to a record and return it. The hash holds a
/// variable's value as `v:<name>`, its expiry (ms since 1970, Redis's clock)
/// as `e:<name>`, and the last batch applied of each instance as
/// `s:<instance>`, so a batch sent again counts once.
///
/// ARGV: record TTL (ms), most variables, instance, batch number (0: read),
/// then for each variable: `s`, `a`, `d` or `n` (set, add, delete, none),
/// name, value, ms until it expires (-1: unchanged). Replies name, `1` or
/// `0` (has a value), value, ms left (-1: none) for each variable.
const RECORD: &str = r"
local key, ttl, most, me = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), ARGV[3]
local seq = tonumber(ARGV[4])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local raw = redis.call('HGETALL', key)
local vals, exps, names, instances, seen = {}, {}, {}, {}, 0
for i = 1, #raw, 2 do
  local kind, name = string.sub(raw[i], 1, 1), string.sub(raw[i], 3)
  if kind == 'v' then vals[name] = raw[i + 1]; names[name] = true
  elseif kind == 'e' then exps[name] = tonumber(raw[i + 1]); names[name] = true
  elseif kind == 's' then
    table.insert(instances, raw[i])
    if name == me then seen = tonumber(raw[i + 1]) end
  end
end
local count = 0
for name in pairs(names) do
  if exps[name] and exps[name] <= now then
    vals[name], exps[name], names[name] = nil, nil, nil
    redis.call('HDEL', key, 'v:' .. name, 'e:' .. name)
  else
    count = count + 1
  end
end
if seq > seen then
  for i = 5, #ARGV, 4 do
    local op, name, arg, left = ARGV[i], ARGV[i + 1], ARGV[i + 2], tonumber(ARGV[i + 3])
    if op == 'd' then
      if names[name] then count = count - 1 end
      vals[name], exps[name], names[name] = nil, nil, nil
      redis.call('HDEL', key, 'v:' .. name, 'e:' .. name)
    end
    local write = op == 's' or op == 'a'
    if (write or left >= 0) and (names[name] or count < most) then
      if not names[name] then names[name] = true; count = count + 1 end
      if op == 'a' then
        local current = tonumber(string.match(vals[name] or '', '^%s*([+-]?%d+)')) or 0
        local sum = math.max(-2^53, math.min(2^53, current + tonumber(arg)))
        arg = string.format('%.0f', sum)
      end
      if write then
        vals[name] = arg
        redis.call('HSET', key, 'v:' .. name, arg)
      end
      if left >= 0 then
        exps[name] = now + left
        redis.call('HSET', key, 'e:' .. name, string.format('%.0f', now + left))
      end
    end
  end
  if #instances > 64 then redis.call('HDEL', key, unpack(instances)) end
  redis.call('HSET', key, 's:' .. me, string.format('%.0f', seq))
  redis.call('PEXPIRE', key, ttl)
end
local out = {}
for name in pairs(names) do
  table.insert(out, name)
  table.insert(out, vals[name] and '1' or '0')
  table.insert(out, vals[name] or '')
  table.insert(out, exps[name] and string.format('%.0f', exps[name] - now) or '-1')
end
return out
";

/// The key of a record: lengths keep one record's parts from reading as
/// another's.
fn record_key(shared: &Shared, out: &Outgoing) -> String {
    shared.key_for(&format!(
        "col:{}:{}:{}:{}",
        out.collection.name(),
        out.web_app.len(),
        out.web_app,
        out.key
    ))
}

/// The script's arguments.
fn arguments(store: &CollectionStore, out: &Outgoing) -> Vec<String> {
    let now = std::time::Instant::now();
    let mut args = vec![
        store.timeout().as_millis().clamp(1, 1 << 50).to_string(),
        MAX_VARIABLES.to_string(),
        format!("{:016x}", store.instance()),
        out.seq.to_string(),
    ];
    for (name, pending) in &out.changes {
        let left = pending.expire.map(|at| at.saturating_duration_since(now));
        let (op, value) = match &pending.write {
            // Expired before it was sent: gone, whatever was written first.
            _ if left.is_some_and(|left| left.is_zero()) => ("d", String::new()),
            Some(Change::Set(value)) => ("s", value.clone()),
            Some(Change::Add(n)) => ("a", n.to_string()),
            Some(Change::Delete) => ("d", String::new()),
            None => ("n", String::new()),
        };
        let left = left.filter(|left| !left.is_zero()).map_or_else(
            || "-1".into(),
            |left| left.as_millis().min(1 << 50).to_string(),
        );
        args.extend([op.to_string(), name.clone(), value, left]);
    }
    args
}

/// The script's reply.
fn variables(reply: Value) -> anyhow::Result<Vec<SharedVariable>> {
    let Value::Array(items) = reply else {
        bail!("Redis reply is not an array");
    };
    let mut items = items.into_iter();
    let mut out = Vec::new();
    while let Some(name) = items.next() {
        let mut next = || {
            items
                .next()
                .context("a variable cut short")?
                .text()
                .map(Option::unwrap_or_default)
        };
        let has_value = next()? == "1";
        let value = next()?;
        let left: i64 = next()?.parse().context("a variable's time left")?;
        out.push(SharedVariable {
            name: name.text()?.unwrap_or_default(),
            value: has_value.then_some(value),
            expires_in: u64::try_from(left).ok().map(Duration::from_millis),
        });
    }
    Ok(out)
}

async fn send(
    shared: &Shared,
    store: &CollectionStore,
    out: &Outgoing,
) -> anyhow::Result<Vec<SharedVariable>> {
    let key = record_key(shared, out);
    let args = arguments(store, out);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let conn = shared.conn().await?;
    variables(conn.eval(RECORD, &[&key], &args).await?)
}

/// Send every waiting change and make every waiting read; false once Redis
/// fails (what failed is sent again later).
pub async fn sync_once(shared: &Arc<Shared>, store: &Arc<CollectionStore>) -> bool {
    loop {
        let batch = store.take_outgoing(BATCH);
        if batch.is_empty() {
            return true;
        }
        // Concurrently: the connection pipelines them.
        let mut sent = tokio::task::JoinSet::new();
        for out in batch {
            let (shared, store) = (Arc::clone(shared), Arc::clone(store));
            sent.spawn(async move {
                match shared::attempt(&shared, "collections", send(&shared, &store, &out)).await {
                    Some(variables) => {
                        store.delivered(out, variables);
                        true
                    }
                    None => {
                        store.undelivered(out);
                        false
                    }
                }
            });
        }
        let mut delivered = true;
        while let Some(ok) = sent.join_next().await {
            delivered &= ok.unwrap_or(false);
        }
        if !delivered {
            return false;
        }
    }
}

/// Share the process's collections every `every`.
pub(super) fn spawn(shared: Arc<Shared>, every: Duration) {
    let start = move || {
        let store = crate::waf::collection_store()?;
        store.enable_sharing(REFRESH.max(every));
        Some(store)
    };
    // At once, so the first requests' changes are noted.
    start();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(every).await;
            let Some(store) = start() else { continue };
            if !sync_once(&shared, &store).await {
                tokio::time::sleep(BACKOFF).await;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use wafi_modsec::engine::persistent::Persistent;

    fn shared(prefix: &str) -> Option<Arc<Shared>> {
        let url = wafi_common::test_env::require("WAFI_TEST_REDIS_URL")?;
        let password = std::env::var("WAFI_TEST_REDIS_PASSWORD").ok().map(|p| {
            let file = wafi_common::scratch::Scratch::file("wafi-redis-password", "txt");
            std::fs::write(&file, p).unwrap();
            file
        });
        let config = super::super::shared::RedisConfig {
            url,
            ca_file: None,
            cert_file: None,
            key_file: None,
            sentinel_password_file: None,
            password_file: password.as_ref().map(|f| f.to_path_buf()),
            managed_identity_object_id: None,
            managed_identity_client_id: None,
            key_prefix: format!(
                "{prefix}-{}-{:x}:",
                std::process::id(),
                wafi_common::rand::u64(..)
            ),
            timeout_ms: 2_000,
            resync_secs: 30,
            collections_sync_ms: 100,
        };
        let errors = wafi_common::metrics::IntCounter::new("e", "e").unwrap();
        let unshared = wafi_common::metrics::IntGauge::new("u", "u").unwrap();
        Some(Arc::new(Shared::new(config, errors, unshared).unwrap()))
    }

    /// One gateway: its own engine and store, counting requests by address.
    struct Instance {
        engine: wafi_modsec::ModSecurity,
        store: Arc<CollectionStore>,
    }

    impl Instance {
        fn new(rules: &str) -> Self {
            let store = Arc::new(CollectionStore::default());
            store.enable_sharing(Duration::from_millis(1));
            let engine = wafi_modsec::ModSecurity::from_string(rules)
                .unwrap()
                .with_collections(Arc::clone(&store));
            Self { engine, store }
        }

        /// The status the rules answer a request from `ip` with.
        fn request(&self, ip: &str) -> u16 {
            let mut tx = self.engine.new_transaction();
            tx.set_client_addr(ip, 1234);
            tx.process_uri("/", "GET", "1.1").unwrap();
            tx.process_request_headers().unwrap();
            tx.intervention().map_or(200, |i| i.status)
        }

        async fn sync(&self, shared: &Arc<Shared>) {
            assert!(sync_once(shared, &self.store).await);
        }
    }

    const RULES: &str = r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR}"
        SecRule IP:blocked "@eq 1" "id:2,phase:1,deny,status:429"
        SecAction "id:3,phase:1,pass,nolog,setvar:ip.hits=+1,expirevar:ip.hits=60"
        SecRule IP:hits "@gt 5" "id:4,phase:1,deny,status:403,setvar:ip.blocked=1,expirevar:ip.blocked=60"
    "#;

    /// Two gateways count one client together, through a real Redis
    /// (WAFI_TEST_REDIS_URL).
    #[tokio::test]
    async fn two_instances_count_one_ip_collection() {
        let Some(shared) = shared("wafi-test-col") else {
            return;
        };
        let (a, b) = (Instance::new(RULES), Instance::new(RULES));
        for _ in 0..3 {
            assert_eq!(a.request("203.0.113.9"), 200);
        }
        a.sync(&shared).await;
        // B has not met the client: the first request reads the shared copy.
        assert_eq!(b.request("203.0.113.9"), 200);
        b.sync(&shared).await;
        // 3 + 1 shared, so B blocks at its third.
        assert_eq!(b.request("203.0.113.9"), 200);
        assert_eq!(b.request("203.0.113.9"), 403);
        b.sync(&shared).await;
        // A still has its own 3; reading fetches B's block.
        std::thread::sleep(Duration::from_millis(5));
        a.request("203.0.113.9");
        a.sync(&shared).await;
        assert_eq!(a.request("203.0.113.9"), 429);
        // Another client is counted apart.
        assert_eq!(a.request("203.0.113.10"), 200);
    }

    /// A batch sent again (its reply lost) is counted once; `setvar`
    /// deletes and expiries reach the shared record.
    #[tokio::test]
    async fn a_batch_sent_again_counts_once() {
        let Some(shared) = shared("wafi-test-again") else {
            return;
        };
        let store = Arc::new(CollectionStore::default());
        store.enable_sharing(Duration::from_millis(1));
        let app: Arc<str> = "a:b".into();
        store.apply(Persistent::Ip, &app, "k", "hits", Change::Add(2));
        store.apply(Persistent::Ip, &app, "k", "gone", Change::Set("x".into()));
        store.expire(Persistent::Ip, &app, "k", "gone", 0);
        let out = store.take_outgoing(1).pop().unwrap();
        let first = send(&shared, &store, &out).await.unwrap();
        let again = send(&shared, &store, &out).await.unwrap();
        for reply in [first, again] {
            assert_eq!(reply.len(), 1, "{reply:?}");
            assert_eq!(reply[0].value.as_deref(), Some("2"));
        }
        store.delivered(out, Vec::new());
        store.apply(Persistent::Ip, &app, "k", "hits", Change::Delete);
        store.apply(Persistent::Ip, &app, "k", "word", Change::Set("ünï".into()));
        store.expire(Persistent::Ip, &app, "k", "word", 60);
        let out = store.take_outgoing(1).pop().unwrap();
        let reply = send(&shared, &store, &out).await.unwrap();
        assert_eq!(reply.len(), 1, "{reply:?}");
        assert_eq!(reply[0].value.as_deref(), Some("ünï"));
        assert!(reply[0].expires_in.unwrap() > Duration::from_secs(50));
    }

    /// Redis unreachable: the instance counts alone and keeps its changes.
    #[tokio::test]
    async fn without_redis_the_instance_counts_alone() {
        let config = super::super::shared::RedisConfig {
            url: format!("redis://{}", wafi_http::testing::refusing_addr()),
            ca_file: None,
            cert_file: None,
            key_file: None,
            sentinel_password_file: None,
            password_file: None,
            managed_identity_object_id: None,
            managed_identity_client_id: None,
            key_prefix: "wafi:".into(),
            timeout_ms: 200,
            resync_secs: 30,
            collections_sync_ms: 100,
        };
        let errors = wafi_common::metrics::IntCounter::new("e", "e").unwrap();
        let unshared = wafi_common::metrics::IntGauge::new("u", "u").unwrap();
        let shared = Arc::new(Shared::new(config, errors.clone(), unshared).unwrap());
        let a = Instance::new(RULES);
        for _ in 0..5 {
            assert_eq!(a.request("203.0.113.9"), 200);
            assert!(!sync_once(&shared, &a.store).await);
        }
        assert_eq!(a.request("203.0.113.9"), 403);
        assert!(errors.get() >= 5);
    }
}
