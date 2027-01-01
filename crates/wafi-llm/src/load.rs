//! Backend load from each node's vLLM `/metrics` (`[load_aware_routing]`),
//! and the prompt prefix that keeps requests on one node's prefix cache
//! (`[prefix_affinity]`).

use std::sync::{Arc, Weak};
use std::time::Duration;

use wafi_common::json::Value;
use wafi_common::sha256::Sha256;
use wafi_http::client::Client;

use crate::Llm;
use crate::nodes::NodeRuntime;
use crate::validate::Endpoint;

/// A `/metrics` answer larger than this is ignored.
const MAX_METRICS_BYTES: usize = 1024 * 1024;
/// Nodes scraped at the same time.
const CONCURRENT_SCRAPES: usize = 32;
/// How long one scrape may take. Not tied to the interval: a busy server is
/// slow to answer, and its load matters most.
pub(crate) const SCRAPE_TIMEOUT: Duration = Duration::from_secs(2);
/// Queue lengths above this are cut to it.
const MAX_COUNT: u32 = (1 << 24) - 1;

/// What a node last reported about itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Load {
    /// Requests queued, waiting for a slot.
    pub waiting: u32,
    /// Requests being generated.
    pub running: u32,
    /// KV cache in use, in thousandths.
    pub kv_permille: u16,
}

impl Load {
    /// One word, so a reader sees one scrape's values together.
    pub(crate) fn pack(self) -> u64 {
        u64::from(self.waiting.min(MAX_COUNT))
            | u64::from(self.running.min(MAX_COUNT)) << 24
            | u64::from(self.kv_permille.min(1000)) << 48
    }

    pub(crate) fn unpack(word: u64) -> Self {
        Self {
            waiting: (word & u64::from(MAX_COUNT)) as u32,
            running: (word >> 24 & u64::from(MAX_COUNT)) as u32,
            kv_permille: (word >> 48) as u16,
        }
    }
}

/// The sample value after a metric's name: an optional label set, then the
/// number and perhaps a timestamp.
fn sample_value(rest: &[u8]) -> Option<f64> {
    let mut rest = rest;
    if rest.first() == Some(&b'{') {
        let (mut i, mut quoted) = (1, false);
        loop {
            match *rest.get(i)? {
                b'\\' if quoted => i += 1,
                b'"' => quoted = !quoted,
                b'}' if !quoted => break,
                _ => {}
            }
            i += 1;
        }
        rest = &rest[i + 1..];
    }
    if !matches!(rest.first(), Some(b' ' | b'\t')) {
        return None;
    }
    let value = rest
        .split(|b| matches!(b, b' ' | b'\t'))
        .find(|t| !t.is_empty())?;
    let value: f64 = std::str::from_utf8(value).ok()?.parse().ok()?;
    (value.is_finite() && value >= 0.0).then_some(value)
}

/// vLLM's load from its Prometheus text: queue and running requests summed
/// over the engines, KV cache use the highest of them. `None` when the queue
/// length is missing or any of these samples is malformed; other metrics are
/// not read.
pub fn parse_metrics(text: &[u8]) -> Option<Load> {
    let (mut waiting, mut running, mut kv) = (None::<f64>, 0f64, 0f64);
    for line in text.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if !line.starts_with(b"vllm:") {
            continue;
        }
        let end = line
            .iter()
            .position(|&b| matches!(b, b'{' | b' ' | b'\t'))
            .unwrap_or(line.len());
        let (name, rest) = line.split_at(end);
        match name {
            b"vllm:num_requests_waiting" => {
                *waiting.get_or_insert(0.0) += sample_value(rest)?;
            }
            b"vllm:num_requests_running" => running += sample_value(rest)?,
            // Renamed from `gpu_cache_usage_perc` in vLLM 0.10.
            b"vllm:kv_cache_usage_perc" | b"vllm:gpu_cache_usage_perc" => {
                let used = sample_value(rest)?;
                if used > 1.0 {
                    return None;
                }
                kv = kv.max(used);
            }
            _ => {}
        }
    }
    let count = |v: f64| v.min(f64::from(MAX_COUNT)) as u32;
    Some(Load {
        waiting: count(waiting?),
        running: count(running),
        kv_permille: (kv * 1000.0) as u16,
    })
}

async fn scrape(client: &Client, base_url: &str, key: Option<&str>) -> Option<Load> {
    let mut request = client.get(format!("{base_url}/metrics"));
    if let Some(key) = key {
        request = request.bearer_auth(key);
    }
    let mut response = request.send().await.ok()?;
    if response.status() != wafi_http_types::StatusCode::OK {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_METRICS_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    parse_metrics(&body)
}

/// Scrape every ready node once and record what each answered. A node that
/// does not answer keeps its last load, which ages out; its circuit is not
/// touched. Returns the nodes that failed.
pub async fn scrape_all(
    client: &Client,
    nodes: Vec<Arc<NodeRuntime>>,
    key: Option<&str>,
    timeout: Duration,
) -> Vec<Arc<NodeRuntime>> {
    let mut nodes: Vec<_> = nodes.into_iter().filter(|n| n.is_ready()).collect();
    let mut failed = Vec::new();
    while !nodes.is_empty() {
        let batch = nodes.split_off(nodes.len().saturating_sub(CONCURRENT_SCRAPES));
        let scrapes = batch.into_iter().map(|node| async move {
            let load = tokio::time::timeout(timeout, scrape(client, &node.base_url, key))
                .await
                .ok()
                .flatten();
            (node, load)
        });
        for (node, load) in wafi_common::future::join_all(scrapes).await {
            match load {
                Some(load) => node.set_load(load),
                None => failed.push(node),
            }
        }
    }
    failed
}

/// Scrape the nodes every `interval` while the gateway lives.
pub(crate) async fn poll(llm: Weak<Llm>, interval: Duration) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Some(llm) = llm.upgrade() else {
            return;
        };
        let failed = scrape_all(
            &llm.app.client,
            llm.nodes.nodes(),
            llm.backend_key.as_deref(),
            SCRAPE_TIMEOUT,
        )
        .await;
        for node in failed {
            llm.metrics
                .node_scrape_failures
                .with_label_values(&[node.id.as_str()])
                .inc();
        }
    }
}

/// Hashes at most `left` bytes of what it is fed.
struct Prefix {
    hash: Sha256,
    left: usize,
    fed: bool,
}

impl Prefix {
    fn feed(&mut self, bytes: &[u8]) {
        let take = bytes.len().min(self.left);
        if take > 0 {
            self.hash.update(&bytes[..take]);
            self.left -= take;
            self.fed = true;
        }
    }

    /// One message: its role, then its texts and image addresses.
    fn message(&mut self, role: &str, content: Option<&Value>) {
        self.feed(role.as_bytes());
        self.feed(b"\0");
        match content {
            Some(Value::String(text)) => self.feed(text.as_bytes()),
            Some(Value::Array(parts)) => {
                for part in parts {
                    if self.left == 0 {
                        break;
                    }
                    let text = part
                        .get("text")
                        .or_else(|| part.pointer("/image_url/url"))
                        .and_then(Value::as_str);
                    if let Some(text) = text {
                        self.feed(text.as_bytes());
                        self.feed(b"\x01");
                    }
                }
            }
            _ => {}
        }
        self.feed(b"\0");
    }

    fn token_ids(&mut self, ids: &[Value]) {
        for id in ids {
            let Some(id) = id.as_u64() else { break };
            if self.left == 0 {
                break;
            }
            self.feed(&(id as u32).to_le_bytes());
        }
    }
}

/// The hash of the start of a request's prompt, `None` when it has none. For
/// a chat, the system messages and the first user message, which every later
/// turn of the conversation repeats; for a completion, the prompt's start (of
/// its first entry, for a batch).
pub fn prefix_key(endpoint: Endpoint, body: &Value, max_bytes: usize) -> Option<u64> {
    let mut prefix = Prefix {
        hash: Sha256::new(),
        left: max_bytes,
        fed: false,
    };
    match endpoint {
        Endpoint::Chat => {
            for message in body.get("messages")?.as_array()? {
                let role = message.get("role").and_then(Value::as_str).unwrap_or("");
                prefix.message(role, message.get("content"));
                if role == "user" || prefix.left == 0 {
                    break;
                }
            }
        }
        Endpoint::Completion => match body.get("prompt")? {
            Value::String(text) => prefix.feed(text.as_bytes()),
            Value::Array(items) => match items.first()? {
                Value::String(text) => prefix.feed(text.as_bytes()),
                Value::Array(ids) => prefix.token_ids(ids),
                _ => prefix.token_ids(items),
            },
            _ => {}
        },
        Endpoint::Responses => {
            if let Some(instructions) = body.get("instructions") {
                prefix.message("system", Some(instructions));
            }
            match body.get("input")? {
                Value::String(text) => prefix.feed(text.as_bytes()),
                Value::Array(items) => {
                    for item in items {
                        let role = item.get("role").and_then(Value::as_str).unwrap_or("");
                        prefix.message(role, item.get("content"));
                        if role == "user" || prefix.left == 0 {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
        // No prefix cache to share: an embedding is one forward pass.
        Endpoint::Embeddings => return None,
    }
    if !prefix.fed {
        return None;
    }
    let digest = prefix.hash.finalize();
    Some(u64::from_le_bytes(
        digest[..8].try_into().expect("32 bytes"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wafi_common::json;

    fn load(waiting: u32, running: u32, kv_permille: u16) -> Option<Load> {
        Some(Load {
            waiting,
            running,
            kv_permille,
        })
    }

    #[test]
    fn parses_vllm_metrics() {
        let text = b"# HELP vllm:num_requests_waiting Waiting.\n\
            # TYPE vllm:num_requests_waiting gauge\n\
            vllm:num_requests_waiting{engine=\"0\",model_name=\"a } b\\\"\"} 3.0\n\
            vllm:num_requests_waiting{engine=\"1\"} 2 1712000000000\r\n\
            vllm:num_requests_waiting_by_reason{reason=\"capacity\"} 90\n\
            vllm:num_requests_running 7\n\
            vllm:kv_cache_usage_perc{engine=\"0\"} 0.25\n\
            vllm:kv_cache_usage_perc{engine=\"1\"} 0.5\n\
            vllm:e2e_request_latency_seconds_bucket{le=\"+Inf\"} 12\n\
            python_info not a number\n";
        assert_eq!(parse_metrics(text), load(5, 7, 500));
        assert_eq!(
            parse_metrics(b"vllm:num_requests_waiting 0\nvllm:gpu_cache_usage_perc 1\n"),
            load(0, 0, 1000)
        );
        assert_eq!(
            parse_metrics(b"vllm:num_requests_waiting 1e300\n"),
            load(MAX_COUNT, 0, 0)
        );
    }

    #[test]
    fn refuses_a_scrape_it_cannot_trust() {
        for bad in [
            &b""[..],
            b"vllm:num_requests_running 4\n",
            b"vllm:num_requests_waiting\n",
            b"vllm:num_requests_waiting{a=\"}\" 1\n",
            b"vllm:num_requests_waiting{a=\"1\"}1\n",
            b"vllm:num_requests_waiting -1\n",
            b"vllm:num_requests_waiting NaN\n",
            b"vllm:num_requests_waiting +Inf\n",
            b"vllm:num_requests_waiting one\n",
            b"vllm:num_requests_waiting 1\nvllm:num_requests_running x\n",
            b"vllm:num_requests_waiting 1\nvllm:kv_cache_usage_perc 1.5\n",
            b"<html>not metrics</html>",
        ] {
            assert_eq!(
                parse_metrics(bad),
                None,
                "{:?}",
                bad.escape_ascii().to_string()
            );
        }
    }

    #[test]
    fn load_packs_into_a_word() {
        for load in [
            Load::default(),
            Load {
                waiting: MAX_COUNT,
                running: 1,
                kv_permille: 1000,
            },
            Load {
                waiting: 5,
                running: MAX_COUNT,
                kv_permille: 3,
            },
        ] {
            assert_eq!(Load::unpack(load.pack()), load);
        }
    }

    #[test]
    fn a_conversation_keeps_its_key() {
        let key = |messages: Value| {
            prefix_key(Endpoint::Chat, &json!({"messages": messages}), 4096).unwrap()
        };
        let first = key(json!([
            {"role": "system", "content": "Be brief."},
            {"role": "user", "content": "What is a WAF?"},
        ]));
        let later = key(json!([
            {"role": "system", "content": "Be brief."},
            {"role": "user", "content": "What is a WAF?"},
            {"role": "assistant", "content": "A firewall."},
            {"role": "user", "content": "And a CDN?"},
        ]));
        assert_eq!(first, later);
        let other = key(json!([
            {"role": "system", "content": "Be brief."},
            {"role": "user", "content": "What is a CDN?"},
        ]));
        assert_ne!(first, other);
        // The role counts, and a text in parts is read.
        assert_ne!(
            key(json!([{"role": "user", "content": "x"}])),
            key(json!([{"role": "system", "content": "x"}]))
        );
        assert_ne!(
            key(json!([{"role": "user", "content": [{"type": "text", "text": "x"}]}])),
            key(json!([{"role": "user", "content": [{"type": "text", "text": "y"}]}]))
        );
    }

    #[test]
    fn only_the_start_of_the_prompt_counts() {
        let key = |body: Value| prefix_key(Endpoint::Completion, &body, 8);
        assert_eq!(
            key(json!({"prompt": "12345678 one"})),
            key(json!({"prompt": "12345678 two"}))
        );
        assert_eq!(
            key(json!({"prompt": ["abc", "def"]})),
            key(json!({"prompt": "abc"}))
        );
        assert_eq!(
            key(json!({"prompt": [1, 2, 3]})),
            key(json!({"prompt": [1, 2, 4]})),
            "past the byte budget"
        );
        assert_ne!(
            key(json!({"prompt": [[1, 2]]})),
            key(json!({"prompt": [[2, 1]]}))
        );
        assert_eq!(key(json!({"prompt": ""})), None);
        assert_eq!(key(json!({})), None);
        assert_eq!(
            prefix_key(Endpoint::Chat, &json!({"messages": []}), 8),
            None
        );
    }
}
