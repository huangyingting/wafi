//! Contract-native BOLA / IDOR, Object Provenance, and Sequence Integrity
//! tracking (Issues #149, #169).
//!
//! All per-session and per-(actor, endpoint) state is strictly O(1)-bounded and
//! never persists raw object IDs or raw session cookies:
//! - [`MiniHll`]: 64-byte (`p = 6`) HyperLogLog with LinearCounting small-range
//!   correction for distinct object ID estimation.
//! - [`ProvenanceBloom`]: 128-byte (1024-bit, `k = 4`) Bloom filter per session
//!   recording hashes of object IDs issued in prior responses (catches low-and-
//!   slow and 1-shot access to unissued IDs).
//! - [`EndpointBaseline`]: lightweight per-endpoint online EWMA/variance model
//!   of normal per-actor distinct IDs per window (differentiates `/users/{id}/cards`
//!   with P99 ≈ 1 from `/products/{id}` with P99 ≈ 80).
//! - Sequence bitmask + 8-slot overflow ring per session for prerequisite
//!   endpoint checks (`x-wafi-requires`, Cloudflare Sequence Mitigation model).

mod access;
mod config;
mod sketch;
pub use access::{ActorIdentity, ObjectAccess, collect_cookie_header, extract_object_access};
pub(crate) use access::{IssuedKeys, decode_query_component, fold_id_name, id_name_after};
use access::{canonicalize_object_id, collect_json_id_values, issued_pair};
pub use config::{BolaConfig, BolaEndpointRule};
use config::{CompiledEndpointRule, compile_endpoint_rule};
use sketch::{Distinct, keyed_hash_alt};
pub use sketch::{EndpointBaseline, MiniHll, ProvenanceBloom};
pub(crate) use sketch::{cluster_hash, keyed_hash};

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use anyhow::ensure;
use serde::Serialize;
use wafi_common::cidr::IpNet;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::sharded::ShardedMap;

use super::Mode;

/// Reason a BOLA alert fired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BolaReason {
    SequentialTraversal,
    AuthzProbing,
    HighCardinalityHarvest,
    HighCardinalityEnumeration,
    BaselineOutlier,
    UnissuedObjectAccess,
}

impl BolaReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SequentialTraversal => "sequential_traversal",
            Self::AuthzProbing => "authz_probing",
            Self::HighCardinalityHarvest => "high_cardinality_harvest",
            Self::HighCardinalityEnumeration => "high_cardinality_enumeration",
            Self::BaselineOutlier => "baseline_outlier",
            Self::UnissuedObjectAccess => "unissued_object_access",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BolaSeverity {
    Medium,
    High,
}

impl BolaSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Structured BOLA finding emitted by [`BolaTracker`].
#[derive(Clone, Debug, Serialize)]
pub struct BolaAlert {
    pub signal: &'static str,
    pub actor_kind: &'static str,
    pub actor: String,
    pub method: String,
    pub resource: String,
    pub reason: BolaReason,
    pub severity: BolaSeverity,
    pub distinct_ids: u64,
    pub sequential_steps: u64,
    pub total_requests: u64,
    pub ok_2xx: u64,
    pub denied_401_403_404: u64,
    pub denied_ratio: f64,
    pub baseline_mean: Option<f64>,
    pub points: f64,
    pub mode: &'static str,
}

impl BolaAlert {
    pub fn detail(&self) -> String {
        format!(
            "signal={} reason={} severity={} actor={} resource={} {} distinct_ids={} seq_steps={} 2xx={} denied={} ({:.0}%)",
            self.signal,
            self.reason.as_str(),
            self.severity.as_str(),
            self.actor,
            self.method,
            self.resource,
            self.distinct_ids,
            self.sequential_steps,
            self.ok_2xx,
            self.denied_401_403_404,
            self.denied_ratio * 100.0,
        )
    }
}

#[derive(Clone, Debug)]
pub struct BolaBlock {
    pub reason: String,
    pub retry_after: u64,
}

#[derive(Clone, Debug)]
struct BolaEntry {
    window_end: u64,
    ids: Distinct,
    last_numeric_id: Option<u64>,
    sequential_steps: u64,
    total: u64,
    ok_2xx: u64,
    denied: u64,
    next_alert_distinct: u64,
    alerted: bool,
    blocked: bool,
    last_reason: Option<BolaReason>,
}

impl BolaEntry {
    fn new(window_end: u64) -> Self {
        Self {
            window_end,
            ids: Distinct::default(),
            last_numeric_id: None,
            sequential_steps: 0,
            total: 0,
            ok_2xx: 0,
            denied: 0,
            next_alert_distinct: 0,
            alerted: false,
            blocked: false,
            last_reason: None,
        }
    }

    fn reset(&mut self, window_end: u64) {
        self.window_end = window_end;
        self.ids.clear();
        self.last_numeric_id = None;
        self.sequential_steps = 0;
        self.total = 0;
        self.ok_2xx = 0;
        self.denied = 0;
        self.next_alert_distinct = 0;
        self.alerted = false;
        self.blocked = false;
        self.last_reason = None;
    }
}

/// Compact per-session state (~160 bytes) holding Sequence Integrity visited
/// operations and the Object Provenance Bloom Filter.
#[derive(Clone, Debug)]
struct SessionState {
    window_end: u64,
    /// Bitmask for contract operation IDs `0..64`.
    visited_mask: u64,
    /// Ring buffer for contract operation IDs `>= 64`.
    visited_extra: [u16; 8],
    extra_pos: u8,
    /// Bloom filter of response-issued object IDs for this session.
    provenance: ProvenanceBloom,
    issued_count: u32,
}

impl SessionState {
    fn new(window_end: u64) -> Self {
        Self {
            window_end,
            visited_mask: 0,
            visited_extra: [u16::MAX; 8],
            extra_pos: 0,
            provenance: ProvenanceBloom::default(),
            issued_count: 0,
        }
    }

    fn reset(&mut self, window_end: u64) {
        self.window_end = window_end;
        self.visited_mask = 0;
        self.visited_extra = [u16::MAX; 8];
        self.extra_pos = 0;
        self.provenance.clear();
        self.issued_count = 0;
    }

    fn mark_visited(&mut self, op_id: u16) {
        if op_id < 64 {
            self.visited_mask |= 1u64 << op_id;
        } else {
            let idx = (self.extra_pos as usize) & 7;
            self.visited_extra[idx] = op_id;
            self.extra_pos = self.extra_pos.wrapping_add(1);
        }
    }

    fn has_visited(&self, op_id: u16) -> bool {
        if op_id < 64 {
            (self.visited_mask & (1u64 << op_id)) != 0
        } else {
            self.visited_extra.contains(&op_id)
        }
    }
}

/// Endpoints with a learned baseline at most.
const MAX_BASELINES: usize = 4096;

/// Entries looked at to choose the one a full table drops.
const EVICTION_SAMPLE: usize = 32;

/// Bounded per-site BOLA / Provenance / Sequence tracker.
pub struct BolaTracker {
    pub config: BolaConfig,
    allow_principals: Vec<String>,
    allow_nets: Vec<IpNet>,
    base_endpoints: Vec<CompiledEndpointRule>,
    endpoints: wafi_common::current::Current<Vec<CompiledEndpointRule>>,
    entries: ShardedMap<(u64, String), BolaEntry>,
    baselines: ShardedMap<String, EndpointBaseline>,
    sessions: ShardedMap<u64, SessionState>,
    /// Where the next eviction from each full table looks.
    entry_cursor: AtomicUsize,
    session_cursor: AtomicUsize,
    alerts_total: AtomicU64,
    blocks_total: AtomicU64,
    evictions_total: AtomicU64,
}

impl BolaTracker {
    pub fn compile(config: BolaConfig) -> anyhow::Result<Self> {
        ensure!(
            config.window_secs >= 1,
            "api.bola.window_secs must be at least 1"
        );
        ensure!(
            config.distinct_ids >= 2,
            "api.bola.distinct_ids must be at least 2"
        );
        ensure!(
            config.sequential_hits >= 2,
            "api.bola.sequential_hits must be at least 2"
        );
        ensure!(
            config.probe_min_distinct >= 2,
            "api.bola.probe_min_distinct must be at least 2"
        );
        ensure!(
            config.denied_ratio.is_finite() && (0.0..=1.0).contains(&config.denied_ratio),
            "api.bola.denied_ratio must be in 0.0..=1.0"
        );
        ensure!(
            config.baseline_sigma.is_finite() && config.baseline_sigma >= 1.0,
            "api.bola.baseline_sigma must be >= 1.0"
        );
        ensure!(
            config.points.is_finite() && config.points >= 0.0,
            "api.bola.points must be 0 or more"
        );
        ensure!(
            config.max_entries >= 1 && config.max_sessions >= 1,
            "api.bola.max_entries and max_sessions must be at least 1"
        );

        let mut allow_principals = Vec::new();
        let mut allow_nets = Vec::new();
        for item in &config.allow_actors {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(net) = trimmed.parse::<IpNet>() {
                allow_nets.push(net);
            } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                allow_nets.push(IpNet::from(ip.to_canonical()));
            } else {
                if trimmed.starts_with("sso:") && !trimmed.contains('#') {
                    tracing::warn!(
                        actor = trimmed,
                        "api.bola.allow_actors: a signed-in user's ID is sso:<issuer>#<subject>"
                    );
                }
                allow_principals.push(trimmed.to_string());
            }
        }

        let mut endpoints = Vec::with_capacity(config.endpoints.len());
        for ep in &config.endpoints {
            endpoints.push(compile_endpoint_rule(ep, &config)?);
        }

        Ok(Self {
            config,
            allow_principals,
            allow_nets,
            base_endpoints: endpoints.clone(),
            endpoints: wafi_common::current::Current::from_pointee(endpoints),
            entries: ShardedMap::new(),
            baselines: ShardedMap::new(),
            sessions: ShardedMap::new(),
            entry_cursor: AtomicUsize::new(0),
            session_cursor: AtomicUsize::new(0),
            alerts_total: AtomicU64::new(0),
            blocks_total: AtomicU64::new(0),
            evictions_total: AtomicU64::new(0),
        })
    }

    /// Merge contract-declared `x-wafi-bola` overrides from a compiled `Spec`.
    pub fn with_contract_overrides(self, overrides: Vec<BolaEndpointRule>) -> anyhow::Result<Self> {
        self.refresh_contract_overrides(&overrides)?;
        Ok(self)
    }

    /// Atomically refresh contract-declared `x-wafi-bola` overrides (called on
    /// runtime contract reload or custom endpoint upsert/delete).
    pub fn refresh_contract_overrides(&self, overrides: &[BolaEndpointRule]) -> anyhow::Result<()> {
        let mut merged = self.base_endpoints.clone();
        for ep in overrides {
            merged.push(compile_endpoint_rule(ep, &self.config)?);
        }
        self.endpoints.store(std::sync::Arc::new(merged));
        Ok(())
    }

    pub fn is_allowlisted(&self, actor: &ActorIdentity) -> bool {
        if let Some(pid) = &actor.principal_id
            && self.allow_principals.iter().any(|p| p == pid)
        {
            return true;
        }
        let ip = actor.ip.to_canonical();
        self.allow_nets.iter().any(|net| net.contains(&ip))
    }

    fn thresholds(&self, method: &str, resource: &str) -> (u64, u64, u64, f64, f64, Mode) {
        let rules = self.endpoints.load();
        if let Some(ep) = rules.iter().find(|e| e.matches(method, resource)) {
            (
                ep.distinct_ids,
                ep.sequential_hits,
                ep.probe_min_distinct,
                ep.denied_ratio,
                ep.points,
                ep.mode,
            )
        } else {
            (
                self.config.distinct_ids,
                self.config.sequential_hits,
                self.config.probe_min_distinct,
                self.config.denied_ratio,
                self.config.points,
                self.config.mode,
            )
        }
    }

    pub fn redis_key(
        &self,
        site: &str,
        actor: &ActorIdentity,
        access: &ObjectAccess,
        now: u64,
    ) -> String {
        let bucket = now / self.config.window_secs.max(1);
        let res_hash = cluster_hash(&[access.method.as_bytes(), b" ", access.resource.as_bytes()]);
        format!(
            "bola:{site}:{bucket}:{:016x}:{res_hash:016x}",
            actor.cluster_hash
        )
    }

    // ---- Sequence Integrity & Object Provenance (per-session)

    /// Check whether `actor` has satisfied all prerequisite operation IDs
    /// declared in `requires` within the session window.
    pub fn check_sequence(&self, actor: &ActorIdentity, requires: &[u16], now: u64) -> bool {
        if requires.is_empty() || self.is_allowlisted(actor) {
            return true;
        }
        let Some(sess) = self.sessions.get(&actor.hash) else {
            return false;
        };
        if sess.window_end <= now {
            return false;
        }
        requires.iter().all(|&req_id| sess.has_visited(req_id))
    }

    /// The prerequisites of `requires` this instance did not see `actor`
    /// visit.
    pub(crate) fn missing_prerequisites(
        &self,
        actor: &ActorIdentity,
        requires: &[u16],
        now: u64,
    ) -> Vec<u16> {
        let seen = self.sessions.get(&actor.hash);
        let seen = seen.as_ref().filter(|s| s.window_end > now);
        requires
            .iter()
            .copied()
            .filter(|&id| !seen.is_some_and(|s| s.has_visited(id)))
            .collect()
    }

    /// Seconds a session's sequence and provenance state lives.
    pub(crate) fn session_secs(&self) -> u64 {
        self.config.window_secs.max(1) * 4
    }

    /// Record a successful (`2xx`/`3xx`) visit to `op_id` for `actor`.
    pub fn record_visit(&self, actor: &ActorIdentity, op_id: u16, now: u64) {
        let window_end = now.saturating_add(self.config.window_secs.max(1) * 4);
        if !self.sessions.contains_key(&actor.hash)
            && self.sessions.len() >= self.config.max_sessions
        {
            self.evict_one_session();
            if self.sessions.len() >= self.config.max_sessions {
                return;
            }
        }
        let mut sess = self
            .sessions
            .entry(actor.hash)
            .or_insert_with(|| SessionState::new(window_end));
        if now >= sess.window_end {
            sess.reset(window_end);
        }
        sess.mark_visited(op_id);
    }

    /// Record a single object ID issued to `actor` in a response.
    pub fn record_issued_object(
        &self,
        actor: &ActorIdentity,
        slot_name: &str,
        value: &[u8],
        now: u64,
    ) {
        if !self.config.provenance || value.is_empty() {
            return;
        }
        let window_end = now.saturating_add(self.config.window_secs.max(1) * 4);
        if !self.sessions.contains_key(&actor.hash)
            && self.sessions.len() >= self.config.max_sessions
        {
            self.evict_one_session();
            if self.sessions.len() >= self.config.max_sessions {
                return;
            }
        }
        let mut sess = self
            .sessions
            .entry(actor.hash)
            .or_insert_with(|| SessionState::new(window_end));
        if now >= sess.window_end {
            sess.reset(window_end);
        }
        sess.provenance.insert_object(slot_name, value);
        sess.issued_count = sess.issued_count.saturating_add(1);
    }

    /// Extract object ID values for `field_names` from a JSON response body and
    /// insert their hashes into the actor's [`ProvenanceBloom`] (bounded to at
    /// most 256 values per response to prevent CPU amplification).
    /// Returns the filter's bits the IDs set, for other instances.
    pub fn record_issued_from_json(
        &self,
        actor: &ActorIdentity,
        field_names: &[String],
        json_body: &[u8],
        now: u64,
    ) -> Vec<u16> {
        if !self.config.provenance || field_names.is_empty() || json_body.is_empty() {
            return Vec::new();
        }
        let Ok(val) = wafi_common::json::from_slice::<Value>(json_body) else {
            return Vec::new();
        };
        let names: std::collections::BTreeSet<String> =
            field_names.iter().map(|f| fold_id_name(f)).collect();
        let mut extracted: Vec<(String, String)> = Vec::new();
        collect_json_id_values(&val, &names, 0, &mut extracted, 256);
        if extracted.is_empty() {
            return Vec::new();
        }
        let window_end = now.saturating_add(self.config.window_secs.max(1) * 4);
        if !self.sessions.contains_key(&actor.hash)
            && self.sessions.len() >= self.config.max_sessions
        {
            self.evict_one_session();
            if self.sessions.len() >= self.config.max_sessions {
                return Vec::new();
            }
        }
        let mut sess = self
            .sessions
            .entry(actor.hash)
            .or_insert_with(|| SessionState::new(window_end));
        if now >= sess.window_end {
            sess.reset(window_end);
        }
        let mut issued = ProvenanceBloom::default();
        for (slot, id_val) in extracted {
            let canon = canonicalize_object_id(&id_val);
            sess.provenance.insert_object(&slot, canon.as_bytes());
            issued.insert_object(&slot, canon.as_bytes());
            sess.issued_count = sess.issued_count.saturating_add(1);
        }
        issued.positions_set()
    }

    /// Returns `true` if provenance is enabled, this session has previously
    /// received issued object IDs, and one of the requested IDs, the caller's
    /// own `principal.id` aside, is absent from the session Bloom.
    pub fn is_unissued_object(
        &self,
        actor: &ActorIdentity,
        access: &ObjectAccess,
        now: u64,
    ) -> bool {
        self.is_unissued_with(actor, access, None, now)
    }

    /// Whether what other instances issued could change the local verdict
    /// on `access`: it names an unissued object, or this instance gave its
    /// client none.
    pub(crate) fn asks_others(
        &self,
        actor: &ActorIdentity,
        access: &ObjectAccess,
        now: u64,
    ) -> bool {
        self.config.provenance
            && (!access.required.is_empty() || access.too_many_ids)
            && !self.is_allowlisted(actor)
            && (access.unissued == Some(true)
                || !self
                    .sessions
                    .get(&actor.hash)
                    .is_some_and(|s| s.window_end > now && s.issued_count > 0))
    }

    /// [`Self::is_unissued_object`] with what other instances issued to the
    /// actor (`shared`).
    pub(crate) fn is_unissued_with(
        &self,
        actor: &ActorIdentity,
        access: &ObjectAccess,
        shared: Option<&ProvenanceBloom>,
        now: u64,
    ) -> bool {
        if !self.config.provenance
            || (access.required.is_empty() && !access.too_many_ids)
            || self.is_allowlisted(actor)
        {
            return false;
        }
        let shared = shared.filter(|bloom| **bloom != ProvenanceBloom::default());
        let unissued = |local: Option<&ProvenanceBloom>| {
            let issued = |keys: &IssuedKeys| {
                keys.iter().flatten().any(|&(h1, h2)| {
                    local.is_some_and(|b| b.contains_pair(h1, h2))
                        || shared.is_some_and(|b| b.contains_pair(h1, h2))
                })
            };
            access.too_many_ids || !access.required.iter().all(issued)
        };
        let mut local = false;
        for hash in std::iter::once(actor.hash).chain(actor.alt_hashes.iter().copied()) {
            let Some(sess) = self.sessions.get(&hash) else {
                continue;
            };
            if sess.window_end <= now || sess.issued_count == 0 {
                continue;
            }
            local = true;
            if unissued(Some(&sess.provenance)) {
                return true;
            }
        }
        !local && shared.is_some() && unissued(None)
    }

    /// Seed or update an endpoint's normal per-actor baseline (also called
    /// automatically whenever a non-alerted actor window rolls over!).
    pub fn record_baseline_sample(&self, method: &str, resource: &str, distinct_ids: u64) {
        if self.baselines.len() >= MAX_BASELINES {
            let key = format!("{method} {resource}");
            if !self.baselines.contains_key(&key) {
                return;
            }
        }
        let key = format!("{method} {resource}");
        self.baselines.entry(key).or_default().record(distinct_ids);
    }

    // ---- BOLA active check & post-response observation

    pub fn check_blocked(
        &self,
        actor: &ActorIdentity,
        access: &ObjectAccess,
        now: u64,
    ) -> Option<BolaBlock> {
        if !self.config.mode.is_on() || self.is_allowlisted(actor) {
            return None;
        }
        let res_key = format!("{} {}", access.method, access.resource);
        for hash in std::iter::once(actor.hash).chain(actor.alt_hashes.iter().copied()) {
            let key = (hash, res_key.clone());
            let Some(entry) = self.entries.get(&key) else {
                continue;
            };
            if entry.window_end <= now || !entry.blocked {
                continue;
            }
            self.blocks_total.fetch_add(1, Ordering::Relaxed);
            let why = entry.last_reason.map_or("bola_suspect", BolaReason::as_str);
            return Some(BolaBlock {
                reason: format!(
                    "BOLA traversal blocked ({why}): {} {} (~{} distinct IDs)",
                    access.method,
                    access.resource,
                    entry.ids.count()
                ),
                retry_after: entry.window_end.saturating_sub(now).max(1),
            });
        }
        None
    }

    pub fn observe(
        &self,
        actor: &ActorIdentity,
        access: &ObjectAccess,
        status: u16,
        cluster_distinct: Option<u64>,
        now: u64,
    ) -> Option<BolaAlert> {
        if !self.config.mode.is_on() || self.is_allowlisted(actor) {
            return None;
        }
        let res_key = format!("{} {}", access.method, access.resource);
        let key = (actor.hash, res_key.clone());
        let window = self.config.window_secs.max(1);
        let next_window_end = (now / window + 1) * window;

        if !self.entries.contains_key(&key) && self.entries.len() >= self.config.max_entries {
            self.evict_one_entry(now);
            if self.entries.len() >= self.config.max_entries {
                self.evictions_total.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }

        let (distinct_lim, seq_lim, probe_min, denied_ratio_lim, points, mode) =
            self.thresholds(&access.method, &access.resource);

        let mut rolled_clean_sample: Option<u64> = None;
        let mut entry = self
            .entries
            .entry(key)
            .or_insert_with(|| BolaEntry::new(next_window_end));
        if now >= entry.window_end {
            if !entry.alerted && entry.total > 0 {
                rolled_clean_sample = Some(entry.ids.count());
            }
            entry.reset(next_window_end);
        }

        entry.ids.insert(access.id_hash);
        entry.total = entry.total.saturating_add(1);
        if (200..300).contains(&status) {
            entry.ok_2xx = entry.ok_2xx.saturating_add(1);
        } else if matches!(status, 401 | 403 | 404) {
            entry.denied = entry.denied.saturating_add(1);
        }

        if let Some(num) = access.numeric_id {
            if let Some(prev) = entry.last_numeric_id {
                let diff = num.abs_diff(prev);
                if (1..=2).contains(&diff) {
                    entry.sequential_steps = entry.sequential_steps.saturating_add(1);
                }
            }
            entry.last_numeric_id = Some(num);
        }

        let local_distinct = entry.ids.count();
        let distinct = cluster_distinct.map_or(local_distinct, |c| local_distinct.max(c));
        let denied_ratio = if entry.total > 0 {
            entry.denied as f64 / entry.total as f64
        } else {
            0.0
        };

        // Read adaptive per-endpoint baseline (if enough clean windows observed).
        // Never allow the adaptive threshold to exceed the configured policy
        // ceiling `distinct_lim`, preventing attackers from poisoning the
        // baseline upward to disable high-cardinality BOLA detection.
        let (effective_distinct_lim, baseline_mean) = if self.config.adaptive_baseline {
            if let Some(b) = self.baselines.get(&res_key) {
                match b
                    .outlier_threshold(self.config.baseline_min_samples, self.config.baseline_sigma)
                {
                    Some(adaptive) => (
                        adaptive.min(distinct_lim),
                        Some((b.mean() * 100.0).round() / 100.0),
                    ),
                    None => (distinct_lim, None),
                }
            } else {
                (distinct_lim, None)
            }
        } else {
            (distinct_lim, None)
        };

        let unissued = access
            .unissued
            .unwrap_or_else(|| self.is_unissued_object(actor, access, now));

        // Evaluate orthogonal BOLA signals.
        let trigger: Option<(BolaReason, BolaSeverity)> =
            if unissued && (200..300).contains(&status) {
                Some((BolaReason::UnissuedObjectAccess, BolaSeverity::High))
            } else if entry.sequential_steps >= seq_lim && distinct >= seq_lim {
                Some((BolaReason::SequentialTraversal, BolaSeverity::High))
            } else if distinct >= probe_min && denied_ratio >= denied_ratio_lim {
                let sev = if distinct >= effective_distinct_lim {
                    BolaSeverity::High
                } else {
                    BolaSeverity::Medium
                };
                Some((BolaReason::AuthzProbing, sev))
            } else if distinct >= effective_distinct_lim {
                if baseline_mean.is_some() && effective_distinct_lim < distinct_lim {
                    Some((BolaReason::BaselineOutlier, BolaSeverity::High))
                } else {
                    let ok_ratio = entry.ok_2xx as f64 / entry.total.max(1) as f64;
                    if ok_ratio >= 0.7 {
                        Some((BolaReason::HighCardinalityHarvest, BolaSeverity::High))
                    } else {
                        Some((BolaReason::HighCardinalityEnumeration, BolaSeverity::Medium))
                    }
                }
            } else {
                None
            };

        let alert = if let Some((reason, severity)) = trigger {
            if mode == Mode::Block {
                entry.blocked = true;
            }
            entry.last_reason = Some(reason);
            let should_emit = !entry.alerted || distinct >= entry.next_alert_distinct;
            if should_emit {
                entry.alerted = true;
                entry.next_alert_distinct =
                    distinct.saturating_mul(2).max(distinct.saturating_add(1));
                self.alerts_total.fetch_add(1, Ordering::Relaxed);
                Some(BolaAlert {
                    signal: "bola_suspect",
                    actor_kind: actor.kind,
                    actor: actor.label.clone(),
                    method: access.method.clone(),
                    resource: access.resource.clone(),
                    reason,
                    severity,
                    distinct_ids: distinct,
                    sequential_steps: entry.sequential_steps,
                    total_requests: entry.total,
                    ok_2xx: entry.ok_2xx,
                    denied_401_403_404: entry.denied,
                    denied_ratio: (denied_ratio * 1000.0).round() / 1000.0,
                    baseline_mean,
                    points,
                    mode: mode.as_str(),
                })
            } else {
                None
            }
        } else {
            None
        };

        drop(entry);
        if let Some(sample) = rolled_clean_sample {
            self.record_baseline_sample(&access.method, &access.resource, sample.min(distinct_lim));
        }
        alert
    }

    /// Make room among a few entries (the whole table is never read for
    /// one insert): an expired one, else the quietest that has neither
    /// alerted nor blocked. The number of entries looked at.
    fn evict_one_entry(&self, now: u64) -> usize {
        let mut victim: Option<((u64, String), u64)> = None;
        let cursor = self.entry_cursor.fetch_add(1, Ordering::Relaxed);
        let looked = self.entries.sample(cursor, EVICTION_SAMPLE, |key, e| {
            let score = if e.window_end <= now {
                0
            } else if e.alerted || e.blocked {
                return;
            } else {
                e.total.saturating_add(1)
            };
            if victim.as_ref().is_none_or(|(_, best)| score < *best) {
                victim = Some((key.clone(), score));
            }
        });
        if let Some((key, _)) = victim {
            self.entries.remove(&key);
            self.evictions_total.fetch_add(1, Ordering::Relaxed);
        }
        looked
    }

    /// As [`Self::evict_one_entry`]: of a few sessions, the one whose window
    /// ends first (an expired one before any live one).
    fn evict_one_session(&self) -> usize {
        let mut victim: Option<(u64, u64)> = None;
        let cursor = self.session_cursor.fetch_add(1, Ordering::Relaxed);
        let looked = self.sessions.sample(cursor, EVICTION_SAMPLE, |key, s| {
            if victim.is_none_or(|(_, end)| s.window_end < end) {
                victim = Some((*key, s.window_end));
            }
        });
        if let Some((key, _)) = victim {
            self.sessions.remove(&key);
        }
        looked
    }

    /// Sweep expired BOLA windows (feeding clean windows into per-endpoint
    /// baselines) and expired session provenance/sequence states.
    pub fn sweep(&self, now: u64) {
        let mut clean_samples: Vec<(String, u64)> = Vec::new();
        self.entries.retain(|(_, res), e| {
            if e.window_end <= now {
                if !e.alerted && e.total > 0 {
                    clean_samples.push((res.clone(), e.ids.count()));
                }
                false
            } else {
                true
            }
        });
        for (res_key, sample) in clean_samples {
            let cap = res_key
                .split_once(' ')
                .map_or(self.config.distinct_ids, |(m, r)| self.thresholds(m, r).0);
            if self.baselines.len() < MAX_BASELINES || self.baselines.contains_key(&res_key) {
                self.baselines
                    .entry(res_key)
                    .or_default()
                    .record(sample.min(cap));
            }
        }
        self.sessions.retain(|_, s| s.window_end > now);
    }

    /// Each endpoint's learned baseline, for the state kept across restarts.
    pub(super) fn export_baselines(&self) -> BTreeMap<String, EndpointBaseline> {
        self.baselines
            .iter()
            .map(|e| (e.key().clone(), e.clone()))
            .collect()
    }

    pub(super) fn import_baselines(&self, baselines: BTreeMap<String, EndpointBaseline>) {
        for (key, baseline) in baselines.into_iter().take(MAX_BASELINES) {
            self.baselines.insert(key, baseline);
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn summary(&self, now: u64) -> Value {
        let mut active_alerts = 0u64;
        let mut active_blocks = 0u64;
        let mut active_entries = 0u64;
        for e in self.entries.iter() {
            if e.window_end > now {
                active_entries += 1;
                if e.alerted {
                    active_alerts += 1;
                }
                if e.blocked {
                    active_blocks += 1;
                }
            }
        }
        json!({
            "mode": self.config.mode.as_str(),
            "window_secs": self.config.window_secs,
            "adaptive_baseline": self.config.adaptive_baseline,
            "provenance": self.config.provenance,
            "active_tracked": active_entries,
            "active_sessions": self.sessions.len(),
            "endpoints_baselined": self.baselines.len(),
            "active_alerts": active_alerts,
            "active_blocks": active_blocks,
            "alerts_total": self.alerts_total.load(Ordering::Relaxed),
            "blocks_total": self.blocks_total.load(Ordering::Relaxed),
            "evictions_total": self.evictions_total.load(Ordering::Relaxed),
        })
    }
}

#[cfg(test)]
mod eviction_tests {
    use super::*;

    const FULL: usize = 50_000;

    #[test]
    fn a_long_path_or_method_is_counted_under_a_short_name() {
        let long = "x".repeat(20_000);
        for (path, query, extra) in [
            (format!("/{long}/123"), String::new(), vec![]),
            (
                format!("/{long}"),
                "id=7".to_string(),
                vec!["id".to_string()],
            ),
        ] {
            let access =
                extract_object_access(&long, &path, &query, &[], None, None, &extra).unwrap();
            assert!(access.resource.len() <= 512, "{}", access.resource.len());
            assert!(access.method.len() <= 32);
        }
    }

    #[test]
    fn making_room_in_a_full_table_does_not_read_all_of_it() {
        let tracker = BolaTracker::compile(BolaConfig::default()).unwrap();
        for i in 0..FULL as u64 {
            tracker.sessions.insert(i, SessionState::new(100));
            let mut entry = BolaEntry::new(100);
            entry.total = 5;
            tracker
                .entries
                .insert((i, "GET /a/{id}".to_string()), entry);
        }
        for _ in 0..1000 {
            assert_eq!(tracker.evict_one_session(), EVICTION_SAMPLE);
            assert_eq!(tracker.evict_one_entry(1), EVICTION_SAMPLE);
        }
        assert_eq!(tracker.sessions.len(), FULL - 1000);
        assert_eq!(tracker.entries.len(), FULL - 1000);
    }
}
