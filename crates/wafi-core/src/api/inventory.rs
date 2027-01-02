//! Path templates, the endpoint inventory learned from traffic, and its
//! reconciliation with the contract.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::sharded::ShardedMap;

use super::config::ApiConfig;
use super::contract::{ContractDeviation, DeviationKind, Spec};
use super::shapes::{Shapes, body_strings, contract_line};
use super::{MiniHll, SensitiveFieldHit};

/// The longest path template and method an endpoint is recorded under, and
/// the longest name or path kept of it (a header, content type or field).
const MAX_TEMPLATE: usize = 1024;
const MAX_METHOD: usize = 32;
const MAX_NAME: usize = 256;

/// Whether `s` is a canonical hyphenated UUID (`8-4-4-4-12` hex).
pub(crate) fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

/// A path segment as a template part.
pub(crate) fn template_segment(segment: &str) -> &str {
    let is_hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    let digits = segment.strip_prefix('+').unwrap_or(segment);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        "{id}"
    } else if is_uuid(segment) {
        "{uuid}"
    } else if segment.len() >= 16 && is_hex(segment) {
        "{hex}"
    } else if segment.len() >= 24
        && segment.bytes().any(|b| b.is_ascii_digit())
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        "{token}"
    } else {
        segment
    }
}

/// Set on a request, recorded in the inventory, to an operation that takes
/// no body: the body check notes one sent, and the record keeps it.
#[derive(Clone, Default)]
pub(crate) struct UndeclaredBody(Arc<AtomicBool>);

impl UndeclaredBody {
    pub(crate) fn note(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub(crate) fn noted(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// A path's template (`/users/123/orders/9f1c...` -> `/users/{id}/orders/{hex}`).
pub fn template(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for segment in path.split('/').skip(1) {
        out.push('/');
        out.push_str(template_segment(segment));
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Convert a path template (`/api/v1/orders/{id}`) into a strict anchored regex
/// (`^/api/v1/orders/[^/]+/?$`) suitable for a live virtual [`Patch`].
pub fn template_to_path_regex(path_template: &str) -> String {
    let trimmed = path_template.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return "^/$".to_string();
    }
    let mut out = String::from("^");
    for seg in trimmed.split('/').skip(1) {
        out.push('/');
        if seg.starts_with('{') && seg.ends_with('}') && seg.len() > 2 {
            out.push_str("[^/]+");
        } else {
            out.push_str(&regex::escape(seg));
        }
    }
    out.push_str("/?$");
    out
}

/// Parse an API version prefix segment (`/v1/orders/{id}` or `/api/v2/users`)
/// into `(prefix_before_version, version_number, normalized_suffix)` for
/// legacy-version zombie coexistence detection.
fn parse_versioned_path(path: &str) -> Option<(String, u32, String)> {
    let segs: Vec<&str> = path.trim_end_matches('/').split('/').skip(1).collect();
    for (idx, &seg) in segs.iter().enumerate() {
        if let Some(rest) = seg.strip_prefix('v').or_else(|| seg.strip_prefix('V'))
            && !rest.is_empty()
            && rest.len() <= 3
            && rest.bytes().all(|b| b.is_ascii_digit())
            && let Ok(ver) = rest.parse::<u32>()
        {
            let prefix = if idx == 0 {
                String::new()
            } else {
                format!("/{}", segs[..idx].join("/"))
            };
            // Normalize `{param}` names so `/v1/orders/{id}` and `/v2/orders/{orderId}` match.
            let suffix_segs: Vec<&str> = segs[idx + 1..]
                .iter()
                .map(|s| {
                    if s.starts_with('{') && s.ends_with('}') {
                        "{}"
                    } else {
                        *s
                    }
                })
                .collect();
            let suffix = format!("/{}", suffix_segs.join("/"));
            return Some((prefix, ver, suffix));
        }
    }
    None
}

/// Online scalar type & cardinality learner for one discovered query parameter
/// (isomorphic with OpenAPI parameter schemas — infers `integer`, `boolean`,
/// `uuid`, `string` and high-cardinality `x-wafi-object-id` slots with zero
/// hardcoded parameter-name lists).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ParamLearner {
    calls: u64,
    all_int: bool,
    all_bool: bool,
    all_uuid: bool,
    /// Saved clamped: only whether the values are within `0..=20` is read.
    #[serde(serialize_with = "clamped")]
    min_int: Option<i64>,
    #[serde(serialize_with = "clamped")]
    max_int: Option<i64>,
    values: MiniHll,
}

/// An observed value never reaches the saved state.
fn clamped<S: serde::Serializer>(value: &Option<i64>, s: S) -> Result<S::Ok, S::Error> {
    value.map(|v| v.clamp(-1, 21)).serialize(s)
}

impl Default for ParamLearner {
    fn default() -> Self {
        Self {
            calls: 0,
            all_int: true,
            all_bool: true,
            all_uuid: true,
            min_int: None,
            max_int: None,
            values: MiniHll::default(),
        }
    }
}

impl ParamLearner {
    fn observe(&mut self, value: &str) {
        self.calls = self.calls.saturating_add(1);
        if !value.is_empty() && value.len() <= 128 {
            self.values.insert_bytes(value.as_bytes());
        }
        if self.all_int {
            if let Ok(n) = value.parse::<i64>() {
                self.min_int = Some(self.min_int.map_or(n, |cur| cur.min(n)));
                self.max_int = Some(self.max_int.map_or(n, |cur| cur.max(n)));
            } else {
                self.all_int = false;
            }
        }
        if self.all_bool
            && !value.eq_ignore_ascii_case("true")
            && !value.eq_ignore_ascii_case("false")
        {
            self.all_bool = false;
        }
        if self.all_uuid && !is_uuid(value) {
            self.all_uuid = false;
        }
    }

    fn inferred_schema(&self) -> Value {
        let mut s = if self.calls > 0 && self.all_int {
            json!({"type": "integer"})
        } else if self.calls > 0 && self.all_bool {
            json!({"type": "boolean"})
        } else if self.calls > 0 && self.all_uuid {
            json!({"type": "string", "format": "uuid"})
        } else {
            json!({"type": "string"})
        };
        if self.is_inferred_object_slot() {
            s["x-wafi-object-id"] = json!(true);
        }
        s
    }

    /// High-cardinality non-boolean parameter inferred as a BOLA `ObjectSlot`,
    /// excluding small bounded pagination counters (`0..=20`, e.g. `page=1..10`).
    fn is_inferred_object_slot(&self) -> bool {
        if self.all_bool {
            return false;
        }
        if self.all_uuid {
            return true;
        }
        let est = self.values.estimate();
        if est < 12 {
            return false;
        }
        let looks_small_pagination = self.all_int
            && self.min_int.is_some_and(|lo| lo >= 0)
            && self.max_int.is_some_and(|hi| hi <= 20);
        !looks_small_pagination
    }
}

/// Headers worth tracking for header schema drift (custom `x-*` / `api-*` /
/// non-transport headers; ignores standard browser/framing headers).
pub(crate) fn is_notable_api_header(name_lower: &str) -> bool {
    if matches!(
        name_lower,
        "host"
            | "connection"
            | "keep-alive"
            | "content-length"
            | "content-type"
            | "transfer-encoding"
            | "accept"
            | "accept-encoding"
            | "accept-language"
            | "user-agent"
            | "referer"
            | "origin"
            | "cookie"
            | "cache-control"
            | "pragma"
            | "if-none-match"
            | "if-modified-since"
            | "range"
            | "te"
            | "upgrade"
            | "sec-fetch-mode"
            | "sec-fetch-site"
            | "sec-fetch-dest"
            | "sec-fetch-user"
            | "sec-ch-ua"
            | "sec-ch-ua-mobile"
            | "sec-ch-ua-platform"
            | "x-forwarded-for"
            | "x-forwarded-proto"
            | "x-forwarded-host"
            | "x-real-ip"
            | "x-request-id"
            | "x-wafi-principal"
            | "x-wafi-principal-name"
    ) {
        return false;
    }
    name_lower.starts_with("x-")
        || name_lower.starts_with("api-")
        || matches!(name_lower, "authorization" | "idempotency-key")
}

/// What is kept of a map whose keys are not strings.
mod pairs {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<K: Serialize, V: Serialize, S: Serializer>(
        map: &BTreeMap<K, V>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        s.collect_seq(map)
    }

    pub(super) fn deserialize<'de, K, V, D>(d: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Ok(Vec::<(K, V)>::deserialize(d)?.into_iter().collect())
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Endpoint {
    calls: u64,
    /// By status class: 1xx..5xx.
    statuses: [u64; 5],
    /// Exact status code counts (capped at 16 distinct codes for drift checks).
    #[serde(with = "pairs")]
    exact_statuses: BTreeMap<u16, u64>,
    params: BTreeSet<String>,
    param_stats: BTreeMap<String, ParamLearner>,
    headers: BTreeSet<String>,
    content_types: BTreeSet<String>,
    /// Content types of bodies sent where the operation takes none.
    #[serde(default)]
    undeclared_bodies: BTreeSet<String>,
    /// Distinct client sources (64-byte bounded HLL).
    sources: MiniHll,
    /// Bounded top-5 client source IPs for Admin API visibility.
    top_sources: Vec<(IpAddr, u64)>,
    /// Auth Posture tracking: calls with verified principal/auth vs unauth 2xx.
    auth_calls: u64,
    unauth_2xx_calls: u64,
    /// Sensitive-data hits observed in JSON responses: `(json_path, kind) -> count`
    /// (Issue #82, capped at 64 entries per endpoint).
    #[serde(with = "pairs")]
    sensitive_fields: BTreeMap<(String, String), u64>,
    /// What each field's values look like (#197).
    shapes: Shapes,
    /// The password field (and user name field) a request body had: a login
    /// endpoint the operator may declare (#65).
    login_fields: Option<(String, Option<String>)>,
    /// Calls per client and minute, for quota suggestions (kept across a
    /// reload, not a restart).
    #[serde(skip)]
    rates: super::resources::ClientRates,
    first: u64,
    last: u64,
}

impl Endpoint {
    /// Distinct client sources: the HLL's estimate, but never fewer than
    /// the distinct sources `top_sources` holds exactly (up to 5). Two
    /// sources can share one of the HLL's 64 registers (about 1 in 64 for
    /// two), and the estimate would then say one.
    fn distinct_sources(&self) -> u64 {
        self.sources
            .estimate()
            .max(self.top_sources.len() as u64)
            .max(u64::from(self.calls > 0))
    }

    fn record_source(&mut self, ip: IpAddr) {
        let canonical = crate::security::ipset::client_key(ip);
        let s = canonical.to_string();
        self.sources.insert_bytes(s.as_bytes());
        if let Some((_, count)) = self.top_sources.iter_mut().find(|(k, _)| *k == canonical) {
            *count = count.saturating_add(1);
        } else if self.top_sources.len() < 5 {
            self.top_sources.push((canonical, 1));
        } else if let Some(min_pos) = self
            .top_sources
            .iter()
            .enumerate()
            .min_by_key(|(_, (_, c))| *c)
            .map(|(i, _)| i)
            && self.top_sources[min_pos].1 <= 1
        {
            self.top_sources[min_pos] = (canonical, 1);
        }
    }
}

/// Lifecycle state of an endpoint after reconciling live traffic against the
/// site's OpenAPI contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointLifecycle {
    DocumentedActive,
    Drifted,
    Shadow,
    Zombie,
    DocumentedIdle,
}

impl EndpointLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DocumentedActive => "documented_active",
            Self::Drifted => "drifted",
            Self::Shadow => "shadow",
            Self::Zombie => "zombie",
            Self::DocumentedIdle => "documented_idle",
        }
    }
}

/// An [`Inventory`] as it is kept across reloads and restarts.
#[derive(Serialize, Deserialize)]
pub(super) struct SavedInventory {
    started_at: u64,
    overflow: u64,
    endpoints: Vec<(String, String, Endpoint)>,
}

impl SavedInventory {
    /// The endpoints, leaving none.
    pub(super) fn take(&mut self) -> SavedEndpoints {
        SavedEndpoints(std::mem::take(&mut self.endpoints))
    }

    /// Put back the most called of `taken` that encode to `budget` bytes, in
    /// endpoint order.
    pub(super) fn keep_within(
        &mut self,
        SavedEndpoints(mut taken): SavedEndpoints,
        budget: usize,
    ) -> anyhow::Result<()> {
        taken.sort_by_key(|(_, _, e)| std::cmp::Reverse(e.calls));
        let (mut used, mut kept) = (0usize, 0);
        for endpoint in &taken {
            // With the comma before it.
            used += wafi_common::json::to_vec(endpoint)?.len() + 1;
            if used > budget {
                break;
            }
            kept += 1;
        }
        taken.truncate(kept);
        taken.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        self.endpoints = taken;
        Ok(())
    }
}

/// A [`SavedInventory`]'s endpoints, while it is without them.
pub(super) struct SavedEndpoints(Vec<(String, String, Endpoint)>);

/// What clients called (`ContractLearner` + Discovery Inventory).
pub struct Inventory {
    endpoints: ShardedMap<(String, String), Endpoint>,
    /// Calls not recorded (the inventory was full, or the path too long).
    overflow: AtomicU64,
    /// Unix timestamp when this inventory started collecting.
    started_at: AtomicU64,
}

impl Default for Inventory {
    fn default() -> Self {
        Self {
            endpoints: ShardedMap::new(),
            overflow: AtomicU64::new(0),
            started_at: AtomicU64::new(wafi_common::util::unix_now() as u64),
        }
    }
}

impl Inventory {
    /// Create an inventory anchored at an explicit timestamp (deterministic tests).
    pub fn new_at(started_at: u64) -> Self {
        Self {
            endpoints: ShardedMap::new(),
            overflow: AtomicU64::new(0),
            started_at: AtomicU64::new(started_at),
        }
    }

    /// Everything learned, in endpoint order.
    pub(super) fn export(&self) -> SavedInventory {
        let mut endpoints: Vec<(String, String, Endpoint)> = self
            .endpoints
            .iter()
            .map(|e| (e.key().0.clone(), e.key().1.clone(), e.clone()))
            .collect();
        endpoints.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        SavedInventory {
            started_at: self.started_at.load(Ordering::Relaxed),
            overflow: self.overflow.load(Ordering::Relaxed),
            endpoints,
        }
    }

    /// Take over `saved`, its busiest `max` endpoints; observation counts
    /// from when it started (zombie detection by inactivity).
    pub(super) fn import(&self, mut saved: SavedInventory, max: usize) {
        saved
            .endpoints
            .sort_by_key(|(_, _, e)| std::cmp::Reverse(e.calls));
        for (method, template, endpoint) in saved.endpoints.into_iter().take(max) {
            self.endpoints.insert((method, template), endpoint);
        }
        self.started_at
            .fetch_min(saved.started_at, Ordering::Relaxed);
        self.overflow.fetch_add(saved.overflow, Ordering::Relaxed);
    }

    /// Record an observed request/response (backward-compatible entry point).
    pub fn record(
        &self,
        max: usize,
        method: &str,
        path: &str,
        query: &str,
        content_type: Option<&str>,
        status: u16,
    ) {
        let now = wafi_common::util::unix_now() as u64;
        self.record_detailed(
            max,
            method,
            path,
            query,
            content_type,
            &[],
            None,
            false,
            status,
            now,
        );
    }

    /// Record rich request/response telemetry into the bounded discovery table
    /// and check for **Authentication Posture Regression** (an endpoint that is
    /// historically >= 95% authenticated suddenly returning unauthenticated `2xx`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_detailed(
        &self,
        max: usize,
        method: &str,
        path: &str,
        query: &str,
        content_type: Option<&str>,
        notable_headers: &[String],
        client_ip: Option<IpAddr>,
        authenticated: bool,
        status: u16,
        now: u64,
    ) -> Option<ContractDeviation> {
        // What the site does not have is not part of its API (scanners
        // would fill the inventory with 404/405/501 noise).
        if matches!(status, 404 | 405 | 501) {
            return None;
        }
        let tpl = template(path);
        if tpl.len() > MAX_TEMPLATE || method.len() > MAX_METHOD {
            self.overflow.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let key = (method.to_ascii_uppercase(), tpl.clone());
        if !self.endpoints.contains_key(&key) && self.endpoints.len() >= max {
            let once = self
                .endpoints
                .iter()
                .find(|e| e.calls <= 1)
                .map(|e| e.key().clone());
            match once {
                Some(old) => {
                    self.endpoints.remove(&old);
                }
                None => {
                    self.overflow.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
        }
        let mut entry = self.endpoints.entry(key).or_default();
        if entry.calls == 0 {
            entry.first = now;
        }

        // Check Auth Posture Regression BEFORE updating counters: if this
        // endpoint has established history (>= 20 calls, >= 95% authenticated)
        // and just served a `2xx` WITHOUT authentication, flag regression!
        let mut auth_regression = None;
        if !authenticated
            && (200..300).contains(&status)
            && entry.calls >= 20
            && entry.auth_calls * 100 >= entry.calls * 95
        {
            let pct = 100.0 * entry.auth_calls as f64 / entry.calls as f64;
            auth_regression = Some(ContractDeviation::new(
                DeviationKind::AuthPostureRegression,
                401,
                format!(
                    "auth posture regression on {} {}: served unauthenticated {status} (historical auth ratio {:.1}% over {} calls)",
                    method.to_ascii_uppercase(),
                    tpl,
                    pct,
                    entry.calls
                ),
            ));
        }

        entry.calls = entry.calls.saturating_add(1);
        entry.last = now;
        if let Some(ip) = client_ip {
            entry.rates.observe(ip, now);
        }
        if authenticated {
            entry.auth_calls = entry.auth_calls.saturating_add(1);
        } else if (200..300).contains(&status) {
            entry.unauth_2xx_calls = entry.unauth_2xx_calls.saturating_add(1);
        }
        if (100..600).contains(&status) {
            entry.statuses[(status / 100 - 1) as usize] += 1;
            if entry.exact_statuses.contains_key(&status) || entry.exact_statuses.len() < 16 {
                *entry.exact_statuses.entry(status).or_insert(0) += 1;
            }
        }
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (raw_name, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
            let name: String = raw_name.chars().take(64).collect();
            if name.is_empty() {
                continue;
            }
            if !entry.params.contains(&name) && entry.params.len() >= 32 {
                break;
            }
            entry.params.insert(name.clone());
            if let Some(ip) = client_ip {
                let value = wafi_common::codec::percent::decode_form_part(raw_val.as_bytes());
                let name = wafi_common::codec::percent::decode_form_part(raw_name.as_bytes());
                entry.shapes.observe(
                    &format!("query.{}", String::from_utf8_lossy(&name)),
                    &String::from_utf8_lossy(&value),
                    ip,
                );
            }
            entry
                .param_stats
                .entry(name)
                .or_default()
                .observe(raw_val.trim());
        }
        for hdr in notable_headers {
            if entry.headers.len() >= 16 {
                break;
            }
            let h = hdr.to_ascii_lowercase();
            if h.len() <= MAX_NAME && is_notable_api_header(&h) {
                entry.headers.insert(h);
            }
        }
        if let Some(ct) = content_type
            && entry.content_types.len() < 8
        {
            let ct = ct
                .split(';')
                .next()
                .unwrap_or(ct)
                .trim()
                .to_ascii_lowercase();
            if !ct.is_empty() && ct.len() <= MAX_NAME {
                entry.content_types.insert(ct);
            }
        }
        if let Some(ip) = client_ip {
            entry.record_source(ip);
        }
        auth_regression
    }

    /// Count what the string values of a JSON request body look like, for
    /// the kind suggestions. Only for an endpoint already recorded, so
    /// requests to paths the site does not have add nothing.
    pub fn observe_body(&self, method: &str, path: &str, body: &[u8], source: IpAddr) {
        let key = (method.to_ascii_uppercase(), template(path));
        if !self.endpoints.contains_key(&key) {
            return;
        }
        let values = body_strings(body);
        if let Some(mut entry) = self.endpoints.get_mut(&key) {
            for (field, value) in values {
                entry.shapes.observe(&field, &value, source);
            }
        }
    }

    /// A body of `content_type` sent to an endpoint whose operation takes
    /// none. Only for an endpoint already recorded.
    pub fn observe_undeclared_body(&self, method: &str, path: &str, content_type: Option<&str>) {
        let key = (method.to_ascii_uppercase(), template(path));
        if let Some(mut entry) = self.endpoints.get_mut(&key)
            && entry.undeclared_bodies.len() < 8
        {
            let essence = content_type
                .and_then(|ct| ct.split(';').next())
                .map(str::trim)
                .filter(|ct| !ct.is_empty() && ct.len() <= 127)
                .unwrap_or("application/octet-stream");
            entry.undeclared_bodies.insert(essence.to_ascii_lowercase());
        }
    }

    /// Note a request body with a password field, for the login endpoint
    /// suggestion. Only for an endpoint already recorded.
    pub fn observe_login_fields(&self, method: &str, path: &str, json: bool, body: &[u8]) {
        if !matches!(method, "POST" | "PUT" | "PATCH") {
            return;
        }
        let key = (method.to_string(), template(path));
        if !self.endpoints.contains_key(&key) {
            return;
        }
        if let Some(fields) = login_fields(json, body)
            && fields.0.len() <= MAX_NAME
            && fields.1.as_ref().is_none_or(|name| name.len() <= MAX_NAME)
            && let Some(mut entry) = self.endpoints.get_mut(&key)
        {
            entry.login_fields = Some(fields);
        }
    }

    /// Merge JSON response sensitive-data field hits into the discovered API
    /// inventory (Issue #82: surfaced in Admin API inventory and OpenAPI export).
    pub fn record_sensitive_fields(
        &self,
        max: usize,
        method: &str,
        path: &str,
        hits: &[SensitiveFieldHit],
    ) {
        self.record_sensitive_fields_for_status(max, method, path, 200, hits);
    }

    /// Status-aware variant of [`Self::record_sensitive_fields`]: skips creating
    /// new inventory entries for `404`/`405`/`501` responses so unauthenticated
    /// scanner noise cannot fill the inventory cap.
    pub fn record_sensitive_fields_for_status(
        &self,
        max: usize,
        method: &str,
        path: &str,
        status: u16,
        hits: &[SensitiveFieldHit],
    ) {
        if hits.is_empty() {
            return;
        }
        let tpl = template(path);
        if tpl.len() > MAX_TEMPLATE || method.len() > MAX_METHOD {
            return;
        }
        let key = (method.to_ascii_uppercase(), tpl);
        if matches!(status, 404 | 405 | 501) && !self.endpoints.contains_key(&key) {
            return;
        }
        if !self.endpoints.contains_key(&key) && self.endpoints.len() >= max {
            return;
        }
        let now = wafi_common::util::unix_now() as u64;
        let mut entry = self.endpoints.entry(key).or_default();
        if entry.first == 0 {
            entry.first = now;
        }
        entry.last = now;
        for h in hits {
            let path = &h.path[..h.path.floor_char_boundary(MAX_NAME)];
            let fkey = (path.to_string(), h.kind.clone());
            if entry.sensitive_fields.contains_key(&fkey) || entry.sensitive_fields.len() < 64 {
                *entry.sensitive_fields.entry(fkey).or_insert(0) += 1;
            }
        }
    }

    /// The raw inventory, busiest endpoints first (preserved for compatibility).
    pub fn list(&self) -> Value {
        let now = wafi_common::util::unix_now() as u64;
        self.reconcile_at(None, &ApiConfig::default(), now)
    }

    /// Four-state reconciliation (`documented_active`, `drifted`, `shadow`,
    /// `zombie`, `documented_idle`) against `spec` at timestamp `now`.
    pub fn reconcile_at(&self, spec: Option<&Spec>, cfg: &ApiConfig, now: u64) -> Value {
        let started = self.started_at.load(Ordering::Relaxed);

        // Build version map across BOTH spec operations and observed active
        // endpoints to detect legacy-version zombie coexistence (`/v1/...`
        // alongside active `/v2/...`).
        let mut max_version: BTreeMap<(String, String, String), u32> = BTreeMap::new();
        if let Some(sp) = spec {
            for op in sp.operations() {
                if !op.deprecated
                    && let Some((prefix, ver, suffix)) = parse_versioned_path(&op.template)
                {
                    let key = (op.method.clone(), prefix, suffix);
                    let cur = max_version.entry(key).or_insert(0);
                    if ver > *cur {
                        *cur = ver;
                    }
                }
            }
        }
        for e in self.endpoints.iter() {
            let ((method, path), v) = (e.key(), e.value());
            if now.saturating_sub(v.last) < cfg.zombie_after_secs
                && let Some((prefix, ver, suffix)) = parse_versioned_path(path)
            {
                let key = (method.clone(), prefix, suffix);
                let cur = max_version.entry(key).or_insert(0);
                if ver > *cur {
                    *cur = ver;
                }
            }
        }

        let mut matched_op_ids: BTreeSet<u16> = BTreeSet::new();
        let mut endpoints: Vec<Value> = Vec::new();
        let mut counts = BTreeMap::<&'static str, u64>::new();
        let mut shadow_high_risk = 0u64;
        let mut filtered_noise = 0u64;
        let mut sensitive_endpoints = 0u64;

        for e in self.endpoints.iter() {
            let ((method, path), v) = (e.key(), e.value());
            let distinct_sources = v.distinct_sources();
            let ok_ratio = if v.calls > 0 {
                v.statuses[1] as f64 / v.calls as f64
            } else {
                0.0
            };
            let auth_ratio = if v.calls > 0 {
                v.auth_calls as f64 / v.calls as f64
            } else {
                0.0
            };
            let mut top_src = v.top_sources.clone();
            top_src.sort_by_key(|a| std::cmp::Reverse(a.1));
            let top_sources_json: Vec<Value> = top_src
                .iter()
                .map(|(ip, c)| json!({"ip": ip.to_string(), "calls": c}))
                .collect();

            let is_legacy_version = parse_versioned_path(path).is_some_and(|(p, ver, suf)| {
                max_version
                    .get(&(method.clone(), p, suf))
                    .is_some_and(|&max_v| max_v > ver)
            });
            let is_inactive = now.saturating_sub(v.last) >= cfg.zombie_after_secs;

            let matched_op = spec.and_then(|s| s.match_discovered_template(method, path));
            let mut drift = json!(null);
            let mut zombie_reason: Option<&'static str> = None;
            let mut risk_level: Option<&'static str> = None;
            let mut risk_score: u8 = 0;
            let mut risk_reasons: Vec<&'static str> = Vec::new();

            let lifecycle = if let Some(op) = matched_op {
                matched_op_ids.insert(op.id);
                // Compute exact contract drift (query params, headers, content-types, statuses).
                let undeclared_query: Vec<String> = v
                    .params
                    .iter()
                    .filter(|p| !op.query_params.iter().any(|qp| qp.name == **p))
                    .cloned()
                    .collect();
                let undeclared_headers: Vec<String> = if op.header_params.is_empty() {
                    Vec::new()
                } else {
                    v.headers
                        .iter()
                        .filter(|h| !op.header_params.iter().any(|hp| hp.name == **h))
                        .cloned()
                        .collect()
                };
                let undeclared_cts: Vec<String> = if op.body_content_types.is_empty() {
                    Vec::new()
                } else {
                    v.content_types
                        .iter()
                        .filter(|ct| !op.body_content_types.contains(*ct))
                        .cloned()
                        .collect()
                };
                let undeclared_statuses: Vec<u16> = if op.response_statuses.is_empty() {
                    Vec::new()
                } else {
                    v.exact_statuses
                        .keys()
                        .copied()
                        .filter(|&code| !op.allows_status(code))
                        .collect()
                };
                let undeclared_body = (!op.takes_body()).then_some(&v.undeclared_bodies);
                let has_drift = !undeclared_query.is_empty()
                    || !undeclared_headers.is_empty()
                    || !undeclared_cts.is_empty()
                    || undeclared_body.is_some_and(|b| !b.is_empty())
                    || !undeclared_statuses.is_empty();
                if has_drift {
                    drift = json!({
                        "undeclared_query_params": undeclared_query,
                        "undeclared_headers": undeclared_headers,
                        "undeclared_content_types": undeclared_cts,
                        "undeclared_request_body": undeclared_body,
                        "undeclared_statuses": undeclared_statuses,
                    });
                }

                if op.deprecated {
                    zombie_reason = Some("deprecated_in_contract");
                    EndpointLifecycle::Zombie
                } else if is_inactive {
                    zombie_reason = Some("inactive_timeout");
                    EndpointLifecycle::Zombie
                } else if is_legacy_version {
                    zombie_reason = Some("legacy_version_coexistence");
                    EndpointLifecycle::Zombie
                } else if has_drift {
                    EndpointLifecycle::Drifted
                } else {
                    EndpointLifecycle::DocumentedActive
                }
            } else if spec.is_some() {
                // Undeclared in OpenAPI spec -> Shadow (after scanner-noise gate).
                if v.calls < cfg.shadow_min_calls || distinct_sources < cfg.shadow_min_sources {
                    filtered_noise += 1;
                    continue;
                }
                // Pure contract/behavioral risk score (no app-specific keyword tables):
                // - 2xx success ratio (endpoint actually responds with data)
                // - unauthenticated 2xx responses (public exposure)
                // - write/mutate HTTP method (POST/PUT/PATCH/DELETE)
                // - call volume & distinct source fan-out
                let mut score: u16 = 20;
                if ok_ratio >= 0.5 && v.statuses[1] > 0 {
                    score += 30;
                    risk_reasons.push("serves_2xx_data");
                }
                if v.unauth_2xx_calls > 0 {
                    score += 25;
                    risk_reasons.push("unauthenticated_2xx");
                }
                if matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                    score += 15;
                    risk_reasons.push("mutating_method");
                }
                if v.calls >= 10 || distinct_sources >= 3 {
                    score += 10;
                    risk_reasons.push("sustained_traffic");
                }
                risk_score = score.min(100) as u8;
                let lvl = if risk_score >= 70 {
                    if !is_legacy_version {
                        shadow_high_risk += 1;
                    }
                    "high"
                } else if risk_score >= 45 {
                    "medium"
                } else {
                    "low"
                };
                risk_level = Some(lvl);
                if is_legacy_version {
                    zombie_reason = Some("legacy_version_coexistence");
                    EndpointLifecycle::Zombie
                } else {
                    EndpointLifecycle::Shadow
                }
            } else if is_inactive {
                zombie_reason = Some("inactive_timeout");
                EndpointLifecycle::Zombie
            } else if is_legacy_version {
                zombie_reason = Some("legacy_version_coexistence");
                EndpointLifecycle::Zombie
            } else {
                EndpointLifecycle::DocumentedActive
            };

            *counts.entry(lifecycle.as_str()).or_insert(0) += 1;
            if !v.sensitive_fields.is_empty() {
                sensitive_endpoints += 1;
            }
            let sensitive_json: Vec<Value> = v
                .sensitive_fields
                .iter()
                .map(|((fpath, kind), &hits)| {
                    let freq = if v.calls > 0 {
                        ((hits as f64 / v.calls as f64).min(1.0) * 1000.0).round() / 1000.0
                    } else {
                        1.0
                    };
                    json!({
                        "path": fpath,
                        "kind": kind,
                        "hits": hits,
                        "frequency": freq,
                    })
                })
                .collect();
            endpoints.push(json!({
                "method": method,
                "path": path,
                "lifecycle": lifecycle.as_str(),
                "calls": v.calls,
                "statuses": {
                    "1xx": v.statuses[0],
                    "2xx": v.statuses[1],
                    "3xx": v.statuses[2],
                    "4xx": v.statuses[3],
                    "5xx": v.statuses[4],
                },
                "ok_2xx_ratio": (ok_ratio * 1000.0).round() / 1000.0,
                "auth_ratio": (auth_ratio * 1000.0).round() / 1000.0,
                "query_params": v.params,
                "headers": v.headers,
                "content_types": v.content_types,
                "login_fields": v.login_fields.as_ref().map(|(password, username)| {
                    json!({"password": password, "username": username})
                }),
                "distinct_sources": distinct_sources,
                "top_sources": top_sources_json,
                // A suggestion: an operator sets `x-wafi-rate-limit`, or
                // nothing changes.
                "rate_per_client": v.rates.report(),
                "first_seen": v.first,
                "last_seen": v.last,
                "drift": drift,
                "zombie_reason": zombie_reason,
                "risk": risk_level,
                "risk_score": risk_score,
                "risk_reasons": risk_reasons,
                "sensitive_data": sensitive_json,
                // Suggestions only: an operator declares a kind, or nothing
                // changes.
                "kind_suggestions": v
                    .shapes
                    .iter()
                    .filter(|(field, _)| {
                        !matched_op
                            .as_ref()
                            .is_some_and(|op| op.kinds.iter().any(|k| k.field == *field))
                    })
                    .filter_map(|(field, shape)| {
                        let (kind, mut suggestion) = shape.suggestion()?;
                        let template = matched_op
                            .as_ref()
                            .map_or(path.as_str(), |op| op.template.as_str());
                        suggestion["contract"] =
                            json!(contract_line(method, template, field, kind)?);
                        suggestion["field"] = json!(field);
                        suggestion["kind"] = json!(kind.as_str());
                        Some(suggestion)
                    })
                    .collect::<Vec<_>>(),
            }));
        }

        // Spec-declared operations that saw zero traffic.
        let mut zombies: Vec<Value> = Vec::new();
        if let Some(sp) = spec {
            let elapsed_since_start = now.saturating_sub(started);
            for op in sp.operations() {
                if matched_op_ids.contains(&op.id) {
                    continue;
                }
                let is_legacy = parse_versioned_path(&op.template).is_some_and(|(p, ver, suf)| {
                    max_version
                        .get(&(op.method.clone(), p, suf))
                        .is_some_and(|&max_v| max_v > ver)
                });
                let (lifecycle, reason) = if op.deprecated {
                    (EndpointLifecycle::Zombie, Some("deprecated_in_contract"))
                } else if is_legacy {
                    (
                        EndpointLifecycle::Zombie,
                        Some("legacy_version_coexistence"),
                    )
                } else if elapsed_since_start >= cfg.zombie_after_secs {
                    (EndpointLifecycle::Zombie, Some("no_traffic_within_ttl"))
                } else {
                    (EndpointLifecycle::DocumentedIdle, None)
                };
                *counts.entry(lifecycle.as_str()).or_insert(0) += 1;
                if lifecycle == EndpointLifecycle::Zombie {
                    zombies.push(json!({
                        "method": op.method,
                        "path": op.template,
                        "lifecycle": lifecycle.as_str(),
                        "zombie_reason": reason,
                        "deprecated": op.deprecated,
                    }));
                }
            }
        }

        endpoints.sort_by(|a, b| b["calls"].as_u64().cmp(&a["calls"].as_u64()));
        json!({
            "endpoints": endpoints,
            "zombies": zombies,
            "summary": {
                "documented_active": counts.get("documented_active").copied().unwrap_or(0),
                "drifted": counts.get("drifted").copied().unwrap_or(0),
                "shadow": counts.get("shadow").copied().unwrap_or(0),
                "shadow_high_risk": shadow_high_risk,
                "zombie": counts.get("zombie").copied().unwrap_or(0),
                "documented_idle": counts.get("documented_idle").copied().unwrap_or(0),
                "filtered_noise": filtered_noise,
                "sensitive_endpoints": sensitive_endpoints,
            },
            "not_recorded": self.overflow.load(Ordering::Relaxed),
        })
    }

    /// An isomorphic OpenAPI 3.0.3 draft of what was observed, including
    /// inferred scalar types, `x-wafi-object-id: true` on high-cardinality
    /// query slots, and inferred `security` when an endpoint is consistently
    /// authenticated. Compiling this draft via [`Spec::compile`] yields a full
    /// live `ApiContract`.
    pub fn openapi(&self, site: &str) -> Value {
        self.build_openapi_doc(site, None, None, 0)
    }

    /// Export a minimal OpenAPI 3.0.3 patch containing only discovered `shadow`
    /// endpoints and `drifted` additions relative to `spec`.
    pub fn openapi_patch(
        &self,
        site: &str,
        spec: Option<&Spec>,
        cfg: &ApiConfig,
        now: u64,
    ) -> Value {
        self.build_openapi_doc(site, spec, Some(cfg), now)
    }

    fn build_openapi_doc(
        &self,
        site: &str,
        patch_against: Option<&Spec>,
        cfg: Option<&ApiConfig>,
        _now: u64,
    ) -> Value {
        let mut paths: BTreeMap<String, wafi_common::json::Map> = BTreeMap::new();
        let mut needs_inferred_auth = false;

        for e in self.endpoints.iter() {
            let ((method, path), v) = (e.key(), e.value());
            let distinct_sources = v.distinct_sources();
            let matched = patch_against.and_then(|s| s.match_discovered_template(method, path));

            if let (Some(c), None) = (cfg, matched)
                && patch_against.is_some()
                && (v.calls < c.shadow_min_calls || distinct_sources < c.shadow_min_sources)
            {
                continue;
            }

            let mut parameters: Vec<Value> = Vec::new();
            let mut responses = wafi_common::json::Map::new();
            let mut request_body_cts: Vec<String> = Vec::new();

            if let Some(op) = matched {
                // Patch mode: emit ONLY drifted additions!
                for q in &v.params {
                    if !op.query_params.iter().any(|qp| qp.name == *q) {
                        let schema = v.param_stats.get(q).map_or_else(
                            || json!({"type": "string"}),
                            ParamLearner::inferred_schema,
                        );
                        parameters.push(json!({
                            "name": q,
                            "in": "query",
                            "required": false,
                            "schema": schema,
                        }));
                    }
                }
                for ct in &v.content_types {
                    if !op.body_content_types.is_empty() && !op.body_content_types.contains(ct) {
                        request_body_cts.push(ct.clone());
                    }
                }
                if !op.takes_body() {
                    request_body_cts.extend(v.undeclared_bodies.iter().cloned());
                }
                for (&code, &count) in &v.exact_statuses {
                    if !op.response_statuses.is_empty() && !op.allows_status(code) {
                        responses.insert(
                            code.to_string(),
                            json!({"description": format!("{count} observed (drifted)")}),
                        );
                    }
                }
                if parameters.is_empty() && request_body_cts.is_empty() && responses.is_empty() {
                    continue;
                }
                let mut patch_op = json!({"x-wafi-patch": "drift"});
                if !parameters.is_empty() {
                    patch_op["parameters"] = Value::Array(parameters);
                }
                if !responses.is_empty() {
                    patch_op["responses"] = Value::Object(responses);
                }
                if !request_body_cts.is_empty() {
                    let mut content = wafi_common::json::Map::new();
                    for ct in request_body_cts {
                        content.insert(ct, json!({"schema": {}}));
                    }
                    patch_op["requestBody"] = json!({"content": content});
                }
                paths
                    .entry(op.template.clone())
                    .or_default()
                    .insert(method.to_ascii_lowercase(), patch_op);
                continue;
            }

            // Full draft or newly discovered shadow endpoint.
            let mut path_params: Vec<Value> = path
                .split('/')
                .filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
                .map(|name| {
                    let schema = if name == "id" {
                        json!({"type": "integer"})
                    } else if name == "uuid" {
                        json!({"type": "string", "format": "uuid"})
                    } else {
                        json!({"type": "string"})
                    };
                    json!({"name": name, "in": "path", "required": true, "schema": schema})
                })
                .collect();
            let mut seen = BTreeMap::<String, usize>::new();
            for p in &mut path_params {
                let name = p["name"].as_str().unwrap_or("").to_string();
                let n = seen.entry(name.clone()).or_insert(0);
                *n += 1;
                if *n > 1 {
                    p["name"] = json!(format!("{name}{n}"));
                }
            }
            parameters.extend(path_params);
            parameters.extend(v.params.iter().map(|q| {
                let schema = v
                    .param_stats
                    .get(q)
                    .map_or_else(|| json!({"type": "string"}), ParamLearner::inferred_schema);
                json!({"name": q, "in": "query", "required": false, "schema": schema})
            }));
            for (i, count) in v.statuses.iter().enumerate() {
                if *count > 0 {
                    responses.insert(
                        format!("{}XX", i + 1),
                        json!({"description": format!("{count} seen")}),
                    );
                }
            }
            let mut operation = json!({
                "parameters": parameters,
                "responses": responses,
                "x-wafi-calls": v.calls,
            });
            if patch_against.is_some() {
                operation["x-wafi-patch"] = json!("shadow");
            }
            if !v.sensitive_fields.is_empty() {
                let sfields: Vec<Value> = v
                    .sensitive_fields
                    .iter()
                    .map(
                        |((fpath, kind), &hits)| json!({"path": fpath, "kind": kind, "hits": hits}),
                    )
                    .collect();
                operation["x-wafi-sensitive-data"] = Value::Array(sfields);
            }
            if v.calls >= 20 && v.auth_calls * 100 >= v.calls * 95 && v.unauth_2xx_calls == 0 {
                needs_inferred_auth = true;
                operation["security"] = json!([{"inferredAuth": []}]);
            }
            if !v.content_types.is_empty() {
                let mut content = wafi_common::json::Map::new();
                for ct in &v.content_types {
                    content.insert(ct.clone(), json!({"schema": {}}));
                }
                operation["requestBody"] = json!({"content": content});
            }
            let mut numbered = String::new();
            let mut counts = BTreeMap::<&str, usize>::new();
            for segment in path.split('/').skip(1) {
                numbered.push('/');
                match segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    Some(name) => {
                        let n = counts.entry(name).or_insert(0);
                        *n += 1;
                        if *n > 1 {
                            numbered.push_str(&format!("{{{name}{n}}}"));
                        } else {
                            numbered.push_str(segment);
                        }
                    }
                    None => numbered.push_str(segment),
                }
            }
            if numbered.is_empty() {
                numbered.push('/');
            }
            paths
                .entry(numbered)
                .or_default()
                .insert(method.to_ascii_lowercase(), operation);
        }

        let mut doc = json!({
            "openapi": "3.0.3",
            "info": {
                "title": site,
                "version": if patch_against.is_some() { "openapi-patch by WaFi" } else { "discovered by WaFi" },
            },
            "paths": paths,
        });
        if needs_inferred_auth {
            doc["components"] = json!({
                "securitySchemes": {
                    "inferredAuth": {
                        "type": "http",
                        "scheme": "bearer",
                    }
                }
            });
        }
        doc
    }
}

const PASSWORD_NAMES: &[&str] = &["password", "passwd", "pwd"];
const USERNAME_NAMES: &[&str] = &["username", "email", "user", "login", "userid", "user_name"];

/// The password field and user name field of a login-like body, as the
/// selectors of `[[sites.<name>.logins]]`.
fn login_fields(json: bool, body: &[u8]) -> Option<(String, Option<String>)> {
    fn named<'a>(names: impl Iterator<Item = &'a str>, wanted: &[&str]) -> Option<&'a str> {
        let mut names = names;
        names.find(|n| wanted.iter().any(|w| n.eq_ignore_ascii_case(w)))
    }
    if !json {
        let names: Vec<String> = body
            .split(|&b| b == b'&')
            .take(64)
            .map(|pair| {
                let name = pair.split(|&b| b == b'=').next().unwrap_or_default();
                let name = wafi_common::codec::percent::decode_form_part(name);
                String::from_utf8_lossy(&name).into_owned()
            })
            .collect();
        let password = named(names.iter().map(String::as_str), PASSWORD_NAMES)?;
        let username = named(names.iter().map(String::as_str), USERNAME_NAMES);
        return Some((password.to_string(), username.map(str::to_string)));
    }
    let root: Value = wafi_common::json::from_slice(body).ok()?;
    // The top level, or one object inside it (`{"user": {...}}`).
    let top = root.as_object()?;
    let nested = top
        .iter()
        .filter_map(|(k, v)| Some((format!("$.{k}."), v.as_object()?)));
    std::iter::once(("$.".to_string(), top))
        .chain(nested)
        .find_map(|(prefix, object)| {
            let strings = || {
                object
                    .iter()
                    .filter(|(_, v)| v.as_str().is_some())
                    .map(|(k, _)| k.as_str())
            };
            let password = named(strings(), PASSWORD_NAMES)?;
            let username = named(strings(), USERNAME_NAMES);
            Some((
                format!("{prefix}{password}"),
                username.map(|u| format!("{prefix}{u}")),
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two sources share one of the HLL's 64 registers about 1 time in 64;
    /// the exact `top_sources` keeps the count right for up to five.
    #[test]
    fn long_text_from_clients_is_not_kept() {
        let inventory = Inventory::default();
        let long = "x".repeat(20_000);
        let hit = SensitiveFieldHit {
            path: format!("$.{long}"),
            kind: "email".into(),
            class: "pii",
        };
        inventory.record_detailed(
            8,
            "POST",
            "/a",
            &format!("{long}=1"),
            Some(&long),
            &[format!("x-{long}")],
            None,
            true,
            200,
            0,
        );
        inventory.observe_login_fields(
            "POST",
            "/a",
            true,
            format!("{{\"{long}\": {{\"password\": \"p\"}}}}").as_bytes(),
        );
        inventory.record_sensitive_fields(8, "POST", "/a", std::slice::from_ref(&hit));
        inventory.record(8, "GET", &format!("/{long}"), "", None, 200);
        inventory.record_sensitive_fields(8, "GET", &format!("/{long}"), &[hit]);
        inventory.record(8, &long, "/b", "", None, 200);

        assert_eq!(inventory.endpoints.len(), 1);
        let entry = inventory.endpoints.iter().next().unwrap();
        assert!(entry.params.iter().all(|p| p.len() <= MAX_NAME));
        assert!(entry.headers.is_empty() && entry.content_types.is_empty());
        assert!(entry.login_fields.is_none());
        assert!(
            entry
                .sensitive_fields
                .keys()
                .all(|(p, _)| p.len() <= MAX_NAME)
        );
        assert_eq!(inventory.overflow.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn two_sources_are_never_counted_as_one() {
        for i in 0..=255u8 {
            let mut e = Endpoint {
                calls: 2,
                ..Endpoint::default()
            };
            e.record_source(IpAddr::from([10, 0, i, 1]));
            e.record_source(IpAddr::from([10, 0, i, 2]));
            assert_eq!(e.distinct_sources(), 2, "10.0.{i}.1 and 10.0.{i}.2");
        }
    }
}
