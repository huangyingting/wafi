//! Requests and tokens per minute across the gateways that share Redis
//! (`[security.redis]`): one pair of buckets per caller, refilled on Redis's
//! clock, so that a caller behind several gateways gets its limit once. While
//! Redis does not answer, each gateway limits by its own buckets
//! (`crate::limits`).

use std::sync::Arc;

use wafi_auth::keys::KeyEntry;
use wafi_core::redis::Value;
use wafi_core::security::shared::{Shared, attempt};

use crate::limits::Rejection;

/// A caller's buckets, refilled: KEYS[1], ARGV requests and tokens per
/// minute.
macro_rules! refill {
    () => {
        "local t = redis.call('TIME') \
         local now = tonumber(t[1]) * 1000000 + tonumber(t[2]) \
         local rpm, tpm = tonumber(ARGV[1]), tonumber(ARGV[2]) \
         local v = redis.call('HMGET', KEYS[1], 'r', 't', 'at') \
         local secs = math.max(0, now - (tonumber(v[3]) or now)) / 1000000 \
         local r = math.min(rpm, (tonumber(v[1]) or rpm) + secs * rpm / 60) \
         local tok = math.min(tpm, (tonumber(v[2]) or tpm) + secs * tpm / 60) "
    };
}

/// Keep them until they would be full again.
macro_rules! store {
    () => {
        "local full = math.max((rpm - r) * 60 / math.max(rpm, 1), \
                               (tpm - tok) * 60 / math.max(tpm, 1)) \
         redis.call('HSET', KEYS[1], 'r', tostring(r), 't', tostring(tok), \
                    'at', string.format('%.0f', now)) \
         redis.call('PEXPIRE', KEYS[1], math.ceil(math.min(full, 86400) * 1000) + 60000) "
    };
}

/// Take a request and its estimated tokens (ARGV[3]). Replies {0, 0}, or
/// {1 (tokens) or 2 (requests), seconds to wait} and takes nothing.
const ADMIT: &str = concat!(
    refill!(),
    "local need = tonumber(ARGV[3]) \
     local needed = math.min(need, tpm) \
     local verdict, wait = 0, 0 \
     if tok <= 0 or (need > 0 and tok < needed) then \
       verdict = 1 \
       wait = (math.max(needed, 1) - tok) * 60 / math.max(tpm, 1) \
     elseif r < 1 then \
       verdict = 2 \
       wait = (1 - r) * 60 / math.max(rpm, 1) \
     else \
       r = r - 1 \
       tok = tok - need \
     end ",
    store!(),
    "return {verdict, math.max(1, math.ceil(wait))}"
);

/// Add ARGV[3] tokens to what was used (negative: give some back).
const CHARGE: &str = concat!(
    refill!(),
    "tok = math.min(tpm, tok - tonumber(ARGV[3])) ",
    store!(),
    "return 1"
);

/// One caller's shared buckets.
pub(crate) struct Quota {
    shared: Arc<Shared>,
    key: String,
    rpm: u32,
    tpm: u64,
}

async fn run(
    shared: Arc<Shared>,
    script: &str,
    key: &str,
    args: [String; 3],
) -> anyhow::Result<Value> {
    let connection = shared.conn().await?;
    let [rpm, tpm, tokens] = &args;
    connection.eval(script, &[key], &[rpm, tpm, tokens]).await
}

impl Quota {
    pub fn new(shared: &Arc<Shared>, caller: &KeyEntry) -> Self {
        Self {
            shared: shared.clone(),
            key: shared.key_for(&format!("llm:quota:{}", caller.id)),
            rpm: caller.rpm,
            tpm: caller.tpm,
        }
    }

    fn args(&self, tokens: i64) -> [String; 3] {
        [
            self.rpm.to_string(),
            self.tpm.to_string(),
            tokens.to_string(),
        ]
    }

    /// Charge a request and its estimated tokens; `None` while Redis does
    /// not answer.
    pub async fn admit(&self, estimate: u64) -> Option<Result<(), Rejection>> {
        let args = self.args(i64::try_from(estimate).unwrap_or(i64::MAX));
        let reply = attempt(&self.shared, "llm quota", async {
            let reply = run(self.shared.clone(), ADMIT, &self.key, args).await?;
            let Value::Array(items) = reply else {
                anyhow::bail!("unexpected reply {reply:?}");
            };
            let mut items = items.into_iter();
            let (Some(verdict), Some(wait)) = (items.next(), items.next()) else {
                anyhow::bail!("short reply");
            };
            Ok((verdict.int()?, wait.int()?))
        })
        .await?;
        let retry_after = reply.1.max(1) as u64;
        Some(match reply.0 {
            0 => Ok(()),
            1 => Err(Rejection::TokenRate { retry_after }),
            _ => Err(Rejection::RequestRate { retry_after }),
        })
    }

    /// Correct the tokens charged at admission by `tokens`, in the
    /// background.
    pub fn charge(&self, tokens: i64) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (shared, key, args) = (self.shared.clone(), self.key.clone(), self.args(tokens));
        runtime.spawn(async move {
            attempt(
                &shared,
                "llm quota",
                run(shared.clone(), CHARGE, &key, args),
            )
            .await;
        });
    }
}
