//! Limits on what a request may consume (OWASP API4: per-operation quotas,
//! page sizes, array lengths) and checks of what an API response allows
//! (API8: CORS grants, security headers). Both are part of
//! `[sites.<name>.api]`; see `docs/security/api-contract.md`.

use std::collections::BTreeMap;
use std::net::IpAddr;

use anyhow::{Context, bail, ensure};
use serde::Deserialize;
use wafi_common::json::Value;
use wafi_http_types::{HeaderMap, HeaderName, HeaderValue, header};

use super::contract::{ContractDeviation, DeviationKind, Operation};
use crate::ratelimit::Rate;

/// Query parameters that ask for a page of that many, besides those the
/// contract marks `x-wafi-pagination`.
const PAGE_SIZE_NAMES: &[&str] = &[
    "limit",
    "page_size",
    "pagesize",
    "per_page",
    "perpage",
    "max_results",
    "maxresults",
    "page[size]",
    "page[limit]",
];

/// How deep a JSON body's arrays and objects are followed.
const MAX_JSON_DEPTH: usize = 128;

fn minute() -> u64 {
    60
}

/// `requests` per `window_secs` for one consumer of one operation.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Quota {
    pub requests: u64,
    #[serde(default = "minute")]
    pub window_secs: u64,
    /// How many may come at once (`requests` when unset).
    pub burst: Option<u64>,
}

impl Quota {
    pub(super) fn check(&self) -> anyhow::Result<()> {
        ensure!(
            self.requests > 0 && self.window_secs > 0 && self.burst != Some(0),
            "a rate limit's requests, window_secs and burst must be above 0"
        );
        Ok(())
    }

    fn rate(&self) -> Rate {
        let mut rate = Rate::new(self.requests, self.window_secs);
        rate.burst = self.burst.unwrap_or(self.requests);
        rate
    }
}

/// `[sites.<name>.api.resources]`: limits for the contract's operations that
/// declare none of their own.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// Per operation and consumer.
    pub rate_limit: Option<Quota>,
    /// The largest page a pagination query parameter may ask for.
    pub max_page_size: Option<u64>,
    /// The most elements any array of a JSON request body may have.
    pub max_array_items: Option<usize>,
}

impl ResourceLimits {
    /// An operation's `x-wafi-rate-limit`, `x-wafi-max-page-size` and
    /// `x-wafi-max-array-items`, each as `field` finds it.
    pub(super) fn from_operation<'a>(field: impl Fn(&str) -> &'a Value) -> anyhow::Result<Self> {
        let number = |name: &str| -> anyhow::Result<Option<u64>> {
            match field(name) {
                Value::Null => Ok(None),
                v => v
                    .as_u64()
                    .filter(|n| *n > 0)
                    .map(Some)
                    .with_context(|| format!("{name} is a whole number above 0")),
            }
        };
        let rate_limit = match field("x-wafi-rate-limit") {
            Value::Null => None,
            v => {
                let quota: Quota = wafi_common::json::from_value(v.clone())
                    .context("x-wafi-rate-limit: {requests, window_secs, burst}")?;
                quota.check()?;
                Some(quota)
            }
        };
        Ok(Self {
            rate_limit,
            max_page_size: number("x-wafi-max-page-size")?,
            max_array_items: number("x-wafi-max-array-items")?
                .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
        })
    }

    /// These limits, with `defaults` where they set none.
    pub(crate) fn or(self, defaults: Option<Self>) -> Self {
        let defaults = defaults.unwrap_or_default();
        Self {
            rate_limit: self.rate_limit.or(defaults.rate_limit),
            max_page_size: self.max_page_size.or(defaults.max_page_size),
            max_array_items: self.max_array_items.or(defaults.max_array_items),
        }
    }
}

/// What a request of `operation` exceeds of `limits`: a page too large, or
/// its consumer's quota (the verified principal, else the client address),
/// which this takes from. A tapped copy counts apart, on this instance.
pub(crate) async fn check_request(
    state: &crate::security::state::State,
    site: &str,
    operation: &Operation,
    limits: ResourceLimits,
    query: &str,
    (principal, ip): (Option<&str>, IpAddr),
    tap: bool,
) -> Vec<ContractDeviation> {
    let mut found = Vec::new();
    if let Some(max) = limits.max_page_size {
        found.extend(check_page_size(operation, query, max));
    }
    let Some(quota) = limits.rate_limit else {
        return found;
    };
    let consumer = match principal {
        Some(id) => format!("principal:{id}"),
        // An IPv6 subscriber has a whole /64 of addresses.
        None => format!("ip:{}", crate::security::ipset::client_key(ip)),
    };
    let key = format!(
        "{}:{site}:{} {}#{}:{consumer}",
        if tap { "api-quota-tap" } else { "api-quota" },
        operation.method,
        operation.template,
        operation.action.as_deref().unwrap_or(""),
    );
    let taken = if tap {
        state.take_local(&key, quota.rate())
    } else {
        state.take(&key, quota.rate()).await
    };
    if let Err(wait) = taken {
        let mut over = ContractDeviation::new(
            DeviationKind::RateLimitExceeded,
            429,
            format!(
                "over {} requests in {}s to {} {}",
                quota.requests, quota.window_secs, operation.method, operation.template
            ),
        );
        over.retry_after = Some(wait);
        found.push(over);
    }
    found
}

/// A query that asks for a larger page than allowed: a number above `max`,
/// or a negative one (which many applications read as "all").
pub(crate) fn check_page_size(
    operation: &Operation,
    query: &str,
    max: u64,
) -> Option<ContractDeviation> {
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = super::bola::decode_query_component(name);
        let paged = PAGE_SIZE_NAMES.iter().any(|n| name.eq_ignore_ascii_case(n))
            || operation
                .query_params
                .iter()
                .any(|p| p.pagination && p.name == name && !is_page_index(&p.name));
        if !paged {
            continue;
        }
        let value = super::bola::decode_query_component(value);
        let text = value.trim();
        let (negative, digits) = match text.strip_prefix('-') {
            Some(digits) => (true, digits),
            None => (false, text.strip_prefix('+').unwrap_or(text)),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        // Too many digits to hold is above any limit.
        let number = digits.parse::<u64>().unwrap_or(u64::MAX);
        if (negative && number != 0) || number > max {
            return Some(ContractDeviation::new(
                DeviationKind::ResourceLimit,
                400,
                format!("page size {name:?} is limited to {max}"),
            ));
        }
    }
    None
}

/// A pagination parameter that says which page, not how large.
fn is_page_index(name: &str) -> bool {
    [
        "page", "offset", "cursor", "after", "before", "skip", "start",
    ]
    .iter()
    .any(|n| name.eq_ignore_ascii_case(n))
}

/// A JSON body with an array of more than `max` elements (or nested deeper
/// than is followed). Reads the text only: whether it is valid JSON is other
/// checks' business.
pub(crate) fn check_arrays(
    content_type: Option<&str>,
    body: &[u8],
    max: usize,
) -> Option<ContractDeviation> {
    let body = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
    let json = content_type
        .is_some_and(|ct| super::is_json_content_type(ct) || super::is_ndjson_content_type(ct))
        || matches!(body.trim_ascii_start().first(), Some(b'{' | b'['));
    if !json {
        return None;
    }
    let refuse = |reason: String| {
        Some(ContractDeviation::new(
            DeviationKind::ResourceLimit,
            400,
            reason,
        ))
    };
    // The open containers: `None` for an object, an array's commas so far.
    let mut open: Vec<Option<usize>> = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    for &b in body {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                if open.len() >= MAX_JSON_DEPTH {
                    return refuse(format!("JSON nested deeper than {MAX_JSON_DEPTH}"));
                }
                open.push((b == b'[').then_some(0));
            }
            b']' | b'}' => {
                open.pop();
            }
            b',' => {
                if let Some(Some(commas)) = open.last_mut() {
                    *commas += 1;
                    // `max` elements have `max - 1` commas between them.
                    if *commas >= max {
                        return refuse(format!("arrays are limited to {max} elements"));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// The clients sampled in a minute, per endpoint.
const SAMPLED_CLIENTS: usize = 64;
/// Client-minutes seen before a limit is suggested.
const SUGGEST_AFTER: u64 = 100;

/// How often each client calls one endpoint in a minute: what a quota is
/// suggested from. The first clients of each minute are counted.
#[derive(Clone, Debug, Default)]
pub(crate) struct ClientRates {
    minute: u64,
    current: Vec<(u64, u32)>,
    /// Past client-minutes by their count: bucket `b` holds those of at
    /// most `2^b` calls.
    past: [u64; 32],
    peak: u32,
}

impl ClientRates {
    pub(crate) fn observe(&mut self, client: IpAddr, now: u64) {
        let minute = now / 60;
        if minute != self.minute {
            for (_, calls) in self.current.drain(..) {
                let bucket = u32::BITS - calls.saturating_sub(1).leading_zeros();
                self.past[bucket.min(31) as usize] += 1;
                self.peak = self.peak.max(calls);
            }
            self.minute = minute;
        }
        let client = {
            use std::hash::{BuildHasher, RandomState};
            static KEYS: std::sync::LazyLock<RandomState> =
                std::sync::LazyLock::new(RandomState::new);
            KEYS.hash_one(client)
        };
        if let Some((_, calls)) = self.current.iter_mut().find(|(c, _)| *c == client) {
            *calls = calls.saturating_add(1);
        } else if self.current.len() < SAMPLED_CLIENTS {
            self.current.push((client, 1));
        }
    }

    /// What was seen, and once there is enough of it a quota of twice what
    /// 99 in 100 client-minutes stayed within (so one scraper does not set
    /// it).
    pub(crate) fn report(&self) -> Option<Value> {
        let seen: u64 = self.past.iter().sum();
        if seen == 0 {
            return None;
        }
        let mut below = 0;
        let p99 = self
            .past
            .iter()
            .enumerate()
            .find_map(|(bucket, n)| {
                below += n;
                (below * 100 >= seen * 99).then_some(1u64 << bucket)
            })
            .unwrap_or(0)
            .min(u64::from(self.peak));
        let suggested = (seen >= SUGGEST_AFTER)
            .then(|| wafi_common::json!({"requests": (p99 * 2).max(10), "window_secs": 60}));
        Some(wafi_common::json!({
            "client_minutes": seen,
            "p99_per_minute": p99,
            "peak_per_minute": self.peak,
            "suggested": suggested,
        }))
    }
}

/// `[sites.<name>.api.responses]`: what a response may allow browsers, and
/// the headers it must carry.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseHeaders {
    /// Origins a response may grant a credentialed cross-origin read
    /// (`https://app.example.com`, `https://*.example.com`). Empty: only
    /// `*` and `null` with credentials are findings.
    pub allowed_origins: Vec<String>,
    /// Headers a successful response must carry, and the value added when
    /// it does not and `security_headers` is enforced. The gateway sets
    /// HSTS and `nosniff` on every response already.
    pub require: BTreeMap<String, String>,
}

/// Something about a response's headers that should not be so.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ResponseFinding {
    pub(crate) kind: DeviationKind,
    pub(crate) detail: String,
    fix: Fix,
}

#[derive(Debug, PartialEq, Eq)]
enum Fix {
    DropGrant,
    Add(HeaderName, HeaderValue),
}

impl ResponseFinding {
    /// Enforce: withdraw the cross-origin grant, or add the header.
    pub(crate) fn apply(&self, headers: &mut HeaderMap) {
        match &self.fix {
            Fix::DropGrant => {
                headers.remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
                headers.remove(header::ACCESS_CONTROL_ALLOW_CREDENTIALS);
            }
            Fix::Add(name, value) => {
                headers.insert(name.clone(), value.clone());
            }
        }
    }
}

impl ResponseHeaders {
    pub(super) fn check_config(&self) -> anyhow::Result<()> {
        for origin in &self.allowed_origins {
            let Some((scheme, host)) = origin.split_once("://") else {
                bail!("allowed_origins: {origin:?} is not scheme://host[:port]");
            };
            let host = host.strip_prefix("*.").unwrap_or(host);
            ensure!(
                !scheme.is_empty()
                    && !host.is_empty()
                    && !host.contains(['/', '*', '?', '#', '@', ' ']),
                "allowed_origins: {origin:?} is not scheme://host[:port]"
            );
        }
        for (name, value) in &self.require {
            HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("require: header name {name:?}"))?;
            HeaderValue::from_str(value).with_context(|| format!("require: {name} value"))?;
        }
        Ok(())
    }

    fn allows(&self, origin: &str) -> bool {
        self.allowed_origins
            .iter()
            .any(|allowed| match allowed.split_once("://*.") {
                Some((scheme, domain)) => origin
                    .split_once("://")
                    .filter(|(s, _)| s.eq_ignore_ascii_case(scheme))
                    .is_some_and(|(_, host)| {
                        host.len() > domain.len() + 1
                            && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
                            && host.as_bytes()[host.len() - domain.len()..]
                                .eq_ignore_ascii_case(domain.as_bytes())
                    }),
                None => allowed.eq_ignore_ascii_case(origin),
            })
    }

    pub(crate) fn check(&self, headers: &HeaderMap) -> Vec<ResponseFinding> {
        let mut found = Vec::new();
        // Browsers grant credentials on exactly `true`.
        let credentialed = headers
            .get_all(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .iter()
            .any(|v| v.as_bytes().trim_ascii() == b"true");
        if credentialed {
            for value in headers.get_all(header::ACCESS_CONTROL_ALLOW_ORIGIN) {
                let origin = String::from_utf8_lossy(value.as_bytes());
                let origin = origin.trim();
                let detail = if origin == "*" || origin == "null" {
                    format!("credentials allowed for origin {origin:?}")
                } else if !self.allowed_origins.is_empty() && !self.allows(origin) {
                    let shown: String = origin.chars().take(200).collect();
                    format!("credentials allowed for unlisted origin {shown:?}")
                } else {
                    continue;
                };
                found.push(ResponseFinding {
                    kind: DeviationKind::CorsMisconfiguration,
                    detail,
                    fix: Fix::DropGrant,
                });
                break;
            }
        }
        for (name, value) in &self.require {
            let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) else {
                continue;
            };
            if !headers.contains_key(&name) {
                found.push(ResponseFinding {
                    kind: DeviationKind::SecurityHeaders,
                    detail: format!("response without {name}"),
                    fix: Fix::Add(name, value),
                });
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_ipv6_subscriber_prefix_shares_one_quota() {
        let doc = wafi_common::yaml::to_json(
            "openapi: 3.0.3\ninfo: {title: q, version: '1'}\npaths:\n  /a:\n    get:\n      \
             x-wafi-rate-limit: {requests: 1, window_secs: 600}\n",
        )
        .unwrap();
        let spec = crate::api::Spec::compile(&doc).unwrap();
        let op = spec.find_operation("GET", "/a").unwrap();
        let state = crate::security::state::State::new(None);
        let ask = async |ip: &str| {
            let ip: IpAddr = ip.parse().unwrap();
            check_request(&state, "s", &op, op.limits, "", (None, ip), false)
                .await
                .len()
        };
        assert_eq!(ask("2001:db8:1:2::1").await, 0);
        assert_eq!(ask("2001:db8:1:2::2").await, 1);
        assert_eq!(ask("2001:db8:1:3::1").await, 0);
        assert_eq!(ask("198.51.100.1").await, 0);
        assert_eq!(ask("::ffff:198.51.100.1").await, 1);
    }

    fn operation(query: &str) -> std::sync::Arc<Operation> {
        let doc = wafi_common::json!({"openapi": "3.0.3", "paths": {"/a": {"get": {
            "parameters": [
                {"name": "n", "in": "query", "x-wafi-pagination": true},
                {"name": "page", "in": "query", "x-wafi-pagination": true},
            ],
        }}}});
        let spec = super::super::Spec::compile(&doc).unwrap();
        spec.check("GET", "/a", query).ok();
        spec.find_operation("GET", "/a").unwrap()
    }

    #[test]
    fn large_and_negative_pages_are_refused() {
        let op = operation("");
        for query in [
            "limit=101",
            "LIMIT=1&limit=1000",
            "per%5Fpage=%3101",
            "page%5Bsize%5D=101",
            "n=101",
            "limit=-1",
            "limit=99999999999999999999999999",
            "limit=+101",
        ] {
            assert!(check_page_size(&op, query, 100).is_some(), "{query}");
        }
        for query in [
            "limit=100",
            "page=5000",
            "limit=all",
            "limit=",
            "limit=-0",
            "q=limit%3D500",
        ] {
            assert!(check_page_size(&op, query, 100).is_none(), "{query}");
        }
    }

    #[test]
    fn long_arrays_are_refused_wherever_they_are() {
        let json = Some("application/json");
        for body in [
            r#"[1,2,3,4]"#,
            r#"{"a":{"b":[[1],[2],[3],[4]]}}"#,
            r#"[{"a":1,"b":2},{},{},{}]"#,
        ] {
            assert!(check_arrays(json, body.as_bytes(), 3).is_some(), "{body}");
        }
        for body in [
            r#"[1,2,3]"#,
            r#"{"a":1,"b":2,"c":3,"d":4,"e":[1,2,3]}"#,
            r#"["a,b,c,d", "\",,,,"]"#,
        ] {
            assert!(check_arrays(json, body.as_bytes(), 3).is_none(), "{body}");
        }
        let deep = "[".repeat(200);
        assert!(check_arrays(json, deep.as_bytes(), 3).is_some());
        // A body sent as something else but shaped like JSON counts too.
        assert!(check_arrays(Some("text/plain"), b" [1,2,3,4]", 3).is_some());
        assert!(check_arrays(Some("text/plain"), b"a,b,c,d,e", 3).is_none());
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_static(name),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn credentialed_cors_grants_are_checked() {
        let config = ResponseHeaders {
            allowed_origins: vec!["https://app.test".into(), "https://*.example.com".into()],
            require: BTreeMap::new(),
        };
        config.check_config().unwrap();
        let grant = |origin: &str| {
            headers(&[
                ("access-control-allow-origin", origin),
                ("access-control-allow-credentials", "true"),
            ])
        };
        for origin in [
            "*",
            "null",
            "https://evil.test",
            "https://example.com",
            "https://evilexample.com",
            "http://a.example.com",
            "https://app.test.evil.test",
        ] {
            let mut h = grant(origin);
            let found = config.check(&h);
            assert_eq!(found.len(), 1, "{origin}");
            found[0].apply(&mut h);
            assert!(h.is_empty(), "{origin}");
        }
        for origin in ["https://app.test", "https://A.Example.com"] {
            assert!(config.check(&grant(origin)).is_empty(), "{origin}");
        }
        // Without credentials nothing is at stake.
        let open = headers(&[("access-control-allow-origin", "*")]);
        assert!(config.check(&open).is_empty());
        // Without a list, only what no browser client needs.
        let unlisted = ResponseHeaders {
            require: BTreeMap::new(),
            ..Default::default()
        };
        assert!(unlisted.check(&grant("https://evil.test")).is_empty());
        assert_eq!(unlisted.check(&grant("*")).len(), 1);
    }

    #[test]
    fn a_quota_is_suggested_from_what_most_clients_do() {
        let client = |i: u32| IpAddr::from(std::net::Ipv4Addr::from(i));
        let mut rates = ClientRates::default();
        assert!(rates.report().is_none());
        for minute in 0..50 {
            for c in 0..4 {
                for _ in 0..6 {
                    rates.observe(client(c), minute * 60);
                }
            }
            // One scraper in one minute.
            if minute == 7 {
                for _ in 0..5_000 {
                    rates.observe(client(9), minute * 60);
                }
            }
        }
        rates.observe(client(0), 51 * 60);
        let report = rates.report().unwrap();
        assert_eq!(report["client_minutes"], 201);
        assert_eq!(report["p99_per_minute"], 8);
        assert_eq!(report["peak_per_minute"], 5_000);
        assert_eq!(report["suggested"]["requests"], 16);
        // A flood of clients is sampled, not kept.
        for i in 0..1_000 {
            rates.observe(client(i), 60 * 60);
        }
        assert_eq!(rates.current.len(), SAMPLED_CLIENTS);
    }

    #[test]
    fn required_headers_are_added() {
        let config = ResponseHeaders {
            require: BTreeMap::from([("Cache-Control".into(), "no-store".into())]),
            ..Default::default()
        };
        config.check_config().unwrap();
        let mut h = headers(&[]);
        let found = config.check(&h);
        assert_eq!(found[0].kind, DeviationKind::SecurityHeaders);
        found[0].apply(&mut h);
        assert_eq!(h.get("cache-control").unwrap(), "no-store");
        assert!(config.check(&h).is_empty());
        for bad in ["app.test", "https://", "https://a.test/x", "https://*"] {
            let config = ResponseHeaders {
                allowed_origins: vec![bad.into()],
                ..Default::default()
            };
            assert!(config.check_config().is_err(), "{bad}");
        }
    }
}
