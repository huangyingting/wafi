//! Exact-match answers kept in this process (`[llm_cache]`). An answer is
//! found only by the same caller, sending the same request through the same
//! route and guard: the key is a SHA-256 of all of it, and no request text
//! is kept. Stored answers are those the client got: complete, after output
//! protection.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use wafi_common::cache::Cache;
use wafi_common::json::Value;
use wafi_common::sha256::Sha256;
use wafi_http_types::{HeaderMap, header};

use crate::config::{CacheConfig, CacheEndpoint};
use crate::validate::Endpoint;

/// An entry's weight besides its answer.
const OVERHEAD: u64 = 300;

pub type Key = [u8; 32];

pub struct AnswerCache {
    config: CacheConfig,
    entries: Cache<Key, Arc<Bytes>>,
    evictions_reported: AtomicU64,
}

/// What a request is, as far as its answer depends on it.
pub struct Request<'a> {
    pub endpoint: Endpoint,
    /// The authenticated caller, and how it authenticated.
    pub caller: &'a str,
    pub method: &'a str,
    pub site: &'a str,
    pub route: &'a str,
    /// The guard's generation; 0 without one.
    pub guard: u64,
    /// The body as it goes on, guarded and redacted, with the public model.
    pub body: &'a Value,
}

/// What a client's `Cache-Control` allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Directives {
    pub lookup: bool,
    pub store: bool,
}

pub fn directives(headers: &HeaderMap) -> Directives {
    let mut allowed = Directives {
        lookup: true,
        store: true,
    };
    for value in headers.get_all(header::CACHE_CONTROL) {
        // A value that is not text cannot be read: assume the strictest.
        let Ok(text) = value.to_str() else {
            return Directives {
                lookup: false,
                store: false,
            };
        };
        for directive in text.split(',') {
            let directive = directive.split('=').next().unwrap_or_default().trim();
            if directive.eq_ignore_ascii_case("no-cache") {
                allowed.lookup = false;
            } else if directive.eq_ignore_ascii_case("no-store") {
                allowed.lookup = false;
                allowed.store = false;
            }
        }
    }
    allowed
}

/// Whether `answer`, a backend's 200, is a whole answer worth keeping.
pub fn complete(endpoint: Endpoint, answer: &Value) -> bool {
    let Some(map) = answer.as_object() else {
        return false;
    };
    if map.get("error").is_some_and(|e| !e.is_null()) {
        return false;
    }
    match endpoint {
        Endpoint::Chat | Endpoint::Completion => map
            .get("choices")
            .and_then(Value::as_array)
            .is_some_and(|choices| {
                !choices.is_empty()
                    && choices.iter().all(|c| {
                        c.get("finish_reason")
                            .and_then(Value::as_str)
                            .is_some_and(|r| r != "content_filter")
                    })
            }),
        Endpoint::Responses => map.get("status").and_then(Value::as_str) == Some("completed"),
        Endpoint::Embeddings => crate::responses::is_embeddings_answer(answer),
    }
}

impl AnswerCache {
    pub fn new(config: CacheConfig) -> Self {
        // Each shard holds at least four of the largest answers.
        let shards = config.max_bytes / (config.max_entry_bytes + OVERHEAD) / 4;
        Self {
            entries: Cache::with_max_shards(config.max_bytes, shards),
            evictions_reported: AtomicU64::new(0),
            config,
        }
    }

    /// Whether this request's answer may be looked up and kept: not a
    /// stream, on a listed endpoint, without side effects, and (unless
    /// configured otherwise) one the backend would answer the same again.
    pub fn applies(&self, endpoint: Endpoint, body: &Value) -> bool {
        let listed = match endpoint {
            Endpoint::Chat => CacheEndpoint::Chat,
            Endpoint::Completion => CacheEndpoint::Completions,
            Endpoint::Responses => CacheEndpoint::Responses,
            Endpoint::Embeddings => CacheEndpoint::Embeddings,
        };
        let off = |field| {
            matches!(
                body.get(field),
                None | Some(Value::Null | Value::Bool(false))
            )
        };
        self.config.endpoints.contains(&listed)
            && off("stream")
            && off("store")
            && (self.config.nondeterministic
                || endpoint == Endpoint::Embeddings
                || body.get("temperature").and_then(Value::as_f64) == Some(0.0))
    }

    pub fn key(&self, request: &Request<'_>) -> Option<Key> {
        let body = wafi_common::json::to_vec(request.body).ok()?;
        let mut hash = Sha256::new();
        // Each part with its length, so no two lists of parts read the same.
        let mut part = |bytes: &[u8]| {
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        part(request.endpoint.path().as_bytes());
        part(request.caller.as_bytes());
        part(request.method.as_bytes());
        part(request.site.as_bytes());
        part(request.route.as_bytes());
        part(&request.guard.to_be_bytes());
        part(&body);
        Some(hash.finalize())
    }

    pub fn get(&self, key: &Key) -> Option<Bytes> {
        self.entries.get(key).map(|answer| (*answer).clone())
    }

    pub fn put(&self, key: Key, answer: &Bytes) {
        let size = answer.len() as u64;
        if size > self.config.max_entry_bytes {
            return;
        }
        // A copy of its own: the answer may be a view into a larger buffer.
        let answer = Arc::new(Bytes::copy_from_slice(answer));
        let ttl = Duration::from_secs(self.config.ttl_secs);
        self.entries.insert(key, answer, size + OVERHEAD, Some(ttl));
    }

    /// Bytes held, expired entries not yet dropped included.
    pub fn bytes(&self) -> u64 {
        self.entries.weight()
    }

    /// Entries dropped to make room since the last call.
    pub fn take_evictions(&self) -> u64 {
        let total = self.entries.evictions();
        total.saturating_sub(self.evictions_reported.fetch_max(total, Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use wafi_common::json;
    use wafi_http_types::HeaderValue;

    use super::*;

    fn cache(max_bytes: u64, max_entry_bytes: u64, ttl_secs: u64) -> AnswerCache {
        AnswerCache::new(CacheConfig {
            max_bytes,
            max_entry_bytes,
            ttl_secs,
            endpoints: vec![CacheEndpoint::Chat, CacheEndpoint::Embeddings],
            nondeterministic: false,
        })
    }

    fn request<'a>(body: &'a Value) -> Request<'a> {
        Request {
            endpoint: Endpoint::Chat,
            caller: "k_1",
            method: "ApiKey",
            site: "llm",
            route: "",
            guard: 1,
            body,
        }
    }

    #[test]
    fn every_part_of_a_request_is_in_its_key() {
        let cache = cache(1 << 20, 1 << 10, 60);
        let body =
            json!({"model": "m", "temperature": 0, "messages": [{"role": "user", "content": "a"}]});
        let other =
            json!({"model": "m", "temperature": 0, "messages": [{"role": "user", "content": "b"}]});
        let base = cache.key(&request(&body)).unwrap();
        assert_eq!(base, cache.key(&request(&body)).unwrap());
        let changed: [Request<'_>; 7] = [
            Request {
                endpoint: Endpoint::Completion,
                ..request(&body)
            },
            Request {
                caller: "k_2",
                ..request(&body)
            },
            Request {
                method: "Bearer",
                ..request(&body)
            },
            Request {
                site: "llm2",
                ..request(&body)
            },
            Request {
                route: "/x",
                ..request(&body)
            },
            Request {
                guard: 2,
                ..request(&body)
            },
            request(&other),
        ];
        for (i, request) in changed.iter().enumerate() {
            assert_ne!(base, cache.key(request).unwrap(), "part {i}");
        }
        // Parts do not run into each other.
        let a = cache.key(&Request {
            caller: "ab",
            method: "c",
            ..request(&body)
        });
        let b = cache.key(&Request {
            caller: "a",
            method: "bc",
            ..request(&body)
        });
        assert_ne!(a, b);
    }

    #[test]
    fn only_requests_answered_the_same_again_apply() {
        let cache = cache(1 << 20, 1 << 10, 60);
        let chat = |body: Value| cache.applies(Endpoint::Chat, &body);
        assert!(chat(json!({"temperature": 0})));
        assert!(chat(
            json!({"temperature": 0.0, "stream": false, "store": false})
        ));
        assert!(!chat(json!({})));
        assert!(!chat(json!({"temperature": 0.5})));
        assert!(!chat(json!({"temperature": 0, "stream": true})));
        assert!(!chat(json!({"temperature": 0, "store": true})));
        assert!(cache.applies(Endpoint::Embeddings, &json!({"input": "x"})));
        // Not a listed endpoint.
        assert!(!cache.applies(Endpoint::Completion, &json!({"temperature": 0})));
    }

    #[test]
    fn client_directives_are_honoured() {
        let read = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_str(value).unwrap());
            let d = directives(&headers);
            (d.lookup, d.store)
        };
        assert_eq!(
            directives(&HeaderMap::new()),
            Directives {
                lookup: true,
                store: true
            }
        );
        assert_eq!(read("max-age=10"), (true, true));
        assert_eq!(read("No-Cache"), (false, true));
        assert_eq!(read("max-age=0, no-store"), (false, false));
    }

    #[test]
    fn only_whole_answers_are_complete() {
        let chat = |v: Value| complete(Endpoint::Chat, &v);
        assert!(chat(json!({"choices": [{"finish_reason": "stop"}]})));
        assert!(!chat(json!({"choices": []})));
        assert!(!chat(json!({"choices": [{"finish_reason": null}]})));
        assert!(!chat(
            json!({"choices": [{"finish_reason": "content_filter"}]})
        ));
        assert!(!chat(
            json!({"error": {"message": "x"}, "choices": [{"finish_reason": "stop"}]})
        ));
        assert!(complete(
            Endpoint::Responses,
            &json!({"status": "completed", "output": []})
        ));
        assert!(!complete(
            Endpoint::Responses,
            &json!({"status": "incomplete"})
        ));
    }

    #[test]
    fn answers_over_the_entry_limit_are_not_kept() {
        let cache = cache(1 << 20, 1 << 10, 60);
        cache.put([1; 32], &Bytes::from(vec![b'a'; 1024]));
        cache.put([2; 32], &Bytes::from(vec![b'b'; 1025]));
        assert_eq!(cache.get(&[1; 32]).unwrap().len(), 1024);
        assert!(cache.get(&[2; 32]).is_none());
    }

    /// The smallest limits accepted still keep several of the largest
    /// answers, however many cores (and so shards) there are.
    #[test]
    fn the_largest_answers_are_kept_at_every_accepted_limit() {
        for (max_bytes, max_entry) in [
            (1u64 << 20, 1u64 << 18),
            (1 << 20, 1 << 10),
            (256 << 20, 32 << 20),
        ] {
            let cache = cache(max_bytes, max_entry, 60);
            let answer = Bytes::from(vec![b'a'; max_entry as usize]);
            let mut key = [0; 32];
            for i in 0..3u8 {
                key[0] = i;
                cache.put(key, &answer);
            }
            for i in 0..3u8 {
                key[0] = i;
                assert!(
                    cache.get(&key).is_some(),
                    "{max_bytes}/{max_entry}: entry {i}"
                );
            }
            for i in 3..=31u8 {
                key[0] = i;
                cache.put(key, &answer);
                assert!(cache.get(&key).is_some(), "the newest is kept");
                assert!(cache.bytes() <= max_bytes);
            }
        }
    }

    #[test]
    fn answers_expire_and_evictions_are_counted_once() {
        let cache = cache(1 << 20, 1 << 18, 1);
        cache.put([1; 32], &Bytes::from_static(b"x"));
        std::thread::sleep(Duration::from_millis(1100));
        assert!(cache.get(&[1; 32]).is_none());
        let answer = Bytes::from(vec![b'a'; 1 << 18]);
        for i in 0..16u8 {
            cache.put([i; 32], &answer);
        }
        assert!(cache.take_evictions() > 0);
        assert_eq!(cache.take_evictions(), 0);
    }
}
