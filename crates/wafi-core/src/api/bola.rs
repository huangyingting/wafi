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

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, ensure};
use serde::{Deserialize, Serialize};
use wafi_common::cidr::IpNet;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::sharded::ShardedMap;

use super::{Mode, Operation, ParamLocation, template, template_segment};

/// Deterministic cross-node 64-bit cryptographic hash (domain-separated SHA-256)
/// used for distributed Redis BOLA keys and shared HyperLogLog element hashes
/// so all gateway replicas behind a load balancer aggregate into the same key.
pub(crate) fn cluster_hash(parts: &[&[u8]]) -> u64 {
    let mut h = wafi_common::sha256::Sha256::new();
    h.update(b"wafi-bola-v1\0");
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    let digest = h.finalize();
    u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// Process-local keyed 64-bit hash so raw object IDs and session tokens are
/// never stored and cannot be precomputed for local hash-collision DoS.
pub(crate) fn keyed_hash(parts: &[&[u8]]) -> u64 {
    static STATE: OnceLock<RandomState> = OnceLock::new();
    let mut h = STATE.get_or_init(RandomState::new).build_hasher();
    for p in parts {
        h.write_usize(p.len());
        h.write(p);
    }
    h.finish()
}

/// Secondary independent 64-bit hash for Kirsch-Mitzenmacher Bloom double
/// hashing.
#[inline]
fn keyed_hash_alt(parts: &[&[u8]]) -> u64 {
    static STATE: OnceLock<RandomState> = OnceLock::new();
    let mut h = STATE.get_or_init(RandomState::new).build_hasher();
    for p in parts {
        h.write_usize(p.len());
        h.write(p);
    }
    h.finish()
}

/// 64-register (`p = 6`, 64 bytes) HyperLogLog cardinality estimator with
/// LinearCounting small-range correction.
///
/// ~10–13% RSE up to millions of distinct items, using exactly 64 bytes and
/// zero heap allocations. Small counts are close, not exact: two items that
/// share a register count as one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiniHll {
    registers: [u8; 64],
}

impl Default for MiniHll {
    fn default() -> Self {
        Self { registers: [0; 64] }
    }
}

impl MiniHll {
    const M: usize = 64;
    const M_F64: f64 = 64.0;
    const ALPHA_64: f64 = 0.709;

    #[inline]
    pub fn insert_hash(&mut self, hash: u64) {
        let idx = (hash & 0x3f) as usize;
        let w = hash >> 6;
        let rho = if w == 0 {
            59u8
        } else {
            ((w << 6).leading_zeros() as u8) + 1
        };
        if rho > self.registers[idx] {
            self.registers[idx] = rho;
        }
    }

    #[inline]
    pub fn insert_bytes(&mut self, bytes: &[u8]) {
        self.insert_hash(keyed_hash(&[bytes]));
    }

    #[inline]
    pub fn merge(&mut self, other: &Self) {
        for (a, &b) in self.registers.iter_mut().zip(other.registers.iter()) {
            if b > *a {
                *a = b;
            }
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.registers.fill(0);
    }

    pub fn estimate(&self) -> u64 {
        let mut sum = 0.0f64;
        let mut zeros = 0usize;
        for &r in &self.registers {
            if r == 0 {
                zeros += 1;
            }
            sum += 2.0f64.powi(-(i32::from(r)));
        }
        if zeros == Self::M {
            return 0;
        }
        let raw = Self::ALPHA_64 * Self::M_F64 * Self::M_F64 / sum;
        let est = if raw <= 2.5 * Self::M_F64 && zeros > 0 {
            Self::M_F64 * (Self::M_F64 / (zeros as f64)).ln()
        } else {
            raw
        };
        est.round().max(1.0) as u64
    }
}

/// An ID's name as provenance compares it: `order_id`, `orderId` and
/// `Order-ID` are one.
pub(crate) fn fold_id_name(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '_' | '-'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// What a parameter called just `id` may be named in a response, from the
/// path segment before it: `/orders/{id}` takes an `order_id`.
pub(crate) fn id_name_after(segment: &str) -> Option<String> {
    let folded = fold_id_name(segment);
    if folded.is_empty() || folded.starts_with('{') {
        return None;
    }
    let one = if let Some(stem) = folded.strip_suffix("ies") {
        format!("{stem}y")
    } else if let Some(stem) = folded.strip_suffix("es")
        && ["ss", "x", "ch", "sh"].iter().any(|e| stem.ends_with(e))
    {
        stem.to_string()
    } else if folded.ends_with("ss") {
        folded
    } else {
        folded.strip_suffix('s').unwrap_or(&folded).to_string()
    };
    Some(format!("{one}id"))
}

fn issued_pair(folded_name: &str, value: &[u8]) -> (u64, u64) {
    let parts: [&[u8]; 3] = [folded_name.as_bytes(), b"=", value];
    (keyed_hash(&parts), keyed_hash_alt(&parts))
}

/// The hashes one requested ID may have been issued under; any one will do.
pub(crate) type IssuedKeys = [Option<(u64, u64)>; 3];

/// More IDs in one request than are looked up one by one: the request counts
/// as naming an unissued one.
const MAX_REQUIRED_IDS: usize = 256;

/// The IDs a request names that the session must have been issued.
#[derive(Default)]
struct Required {
    keys: Vec<IssuedKeys>,
    overflow: bool,
}

impl Required {
    /// `name` is the parameter's, `after` the literal path segment before a
    /// path parameter. A response's plain `id` names any of them.
    fn push(&mut self, name: &str, after: Option<&str>, value: &str) {
        if self.keys.len() >= MAX_REQUIRED_IDS {
            self.overflow = true;
            return;
        }
        let name = fold_id_name(name);
        let value = value.as_bytes();
        let mut keys: IssuedKeys = [Some(issued_pair("id", value)), None, None];
        if name != "id" {
            keys[1] = Some(issued_pair(&name, value));
        } else if let Some(typed) = after.and_then(id_name_after) {
            keys[2] = Some(issued_pair(&typed, value));
        }
        self.keys.push(keys);
    }
}

/// Compact 128-byte (1024-bit, `k = 4`) Bloom filter tracking object IDs
/// issued to a single session in prior responses.
///
/// At 100 distinct issued objects, false-positive rate is ~1.5% with zero heap
/// allocations and zero raw ID retention.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvenanceBloom {
    bits: [u64; 16],
}

impl ProvenanceBloom {
    #[inline]
    fn positions(h1: u64, h2: u64) -> [usize; 4] {
        let step = h2 | 1;
        [
            (h1 & 1023) as usize,
            (h1.wrapping_add(step) & 1023) as usize,
            (h1.wrapping_add(step.wrapping_mul(2)) & 1023) as usize,
            (h1.wrapping_add(step.wrapping_mul(3)) & 1023) as usize,
        ]
    }

    #[inline]
    pub fn insert_pair(&mut self, h1: u64, h2: u64) {
        for bit in Self::positions(h1, h2) {
            self.bits[bit >> 6] |= 1u64 << (bit & 63);
        }
    }

    #[inline]
    pub fn contains_pair(&self, h1: u64, h2: u64) -> bool {
        Self::positions(h1, h2)
            .into_iter()
            .all(|bit| (self.bits[bit >> 6] & (1u64 << (bit & 63))) != 0)
    }

    #[inline]
    pub fn insert_object(&mut self, slot_name: &str, value: &[u8]) {
        let (h1, h2) = issued_pair(&fold_id_name(slot_name), value);
        self.insert_pair(h1, h2);
    }

    #[inline]
    pub fn contains_object(&self, slot_name: &str, value: &[u8]) -> bool {
        let (h1, h2) = issued_pair(&fold_id_name(slot_name), value);
        self.contains_pair(h1, h2)
    }

    #[inline]
    pub fn clear(&mut self) {
        self.bits.fill(0);
    }
}

/// Configuration for contract-native BOLA / IDOR, Provenance, and Sequence
/// tracking (`[sites.<name>.api.bola]`).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BolaConfig {
    /// `off`, `detect` (default) or `block`.
    #[serde(default)]
    pub mode: Mode,
    /// Tracking window in seconds (default 300s = 5m).
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    /// Fallback distinct-ID threshold before an endpoint has enough baseline
    /// history (default 25).
    #[serde(default = "default_distinct_ids")]
    pub distinct_ids: u64,
    /// Adjacent numeric ID steps (`1 <= |a - b| <= 2`) triggering early
    /// sequential-traversal detection (default 8).
    #[serde(default = "default_sequential_hits")]
    pub sequential_hits: u64,
    /// Minimum distinct IDs before evaluating the `401/403/404` probing ratio.
    #[serde(default = "default_probe_min_distinct")]
    pub probe_min_distinct: u64,
    /// `401/403/404` fraction (`0.0..=1.0`) triggering blind-probing detection.
    #[serde(default = "default_denied_ratio")]
    pub denied_ratio: f64,
    /// Enable per-endpoint online baseline outlier detection: tightens
    /// thresholds below `distinct_ids` on low-cardinality endpoints like
    /// `/users/{id}/cards` without ever exceeding the configured policy ceiling
    /// (configure high-cardinality catalog endpoints via `endpoints` or `x-wafi-bola`).
    #[serde(default = "default_true")]
    pub adaptive_baseline: bool,
    /// Minimum completed actor-windows before adaptive baseline activates.
    #[serde(default = "default_baseline_min_samples")]
    pub baseline_min_samples: u64,
    /// Standard-deviation multiplier (`mean + k * std`) for baseline outliers.
    #[serde(default = "default_baseline_sigma")]
    pub baseline_sigma: f64,
    /// Enable per-session Object Provenance Bloom tracking (records response-
    /// issued IDs and flags access to unissued IDs).
    #[serde(default)]
    pub provenance: bool,
    /// Reputation points awarded to `bola_suspect`.
    #[serde(default = "default_points")]
    pub points: f64,
    /// Maximum `(actor, resource)` tracking entries.
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    /// Maximum per-session provenance/sequence entries.
    #[serde(default = "default_max_entries")]
    pub max_sessions: usize,
    /// Cookie names hashed as actor identity when no verified `Principal` exists.
    #[serde(default)]
    pub session_cookies: Vec<String>,
    /// Optional additional query parameter names treated as object IDs when no
    /// OpenAPI contract specifies `ObjectSlot`s.
    #[serde(default)]
    pub id_query_params: Vec<String>,
    /// Allowlisted principal IDs, client IPs, or CIDRs (e.g. batch ETL jobs).
    #[serde(default)]
    pub allow_actors: Vec<String>,
    /// Optional per-endpoint overrides (`[[sites.<name>.api.bola.endpoints]]`).
    #[serde(default)]
    pub endpoints: Vec<BolaEndpointRule>,
}

impl Default for BolaConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Detect,
            window_secs: default_window_secs(),
            distinct_ids: default_distinct_ids(),
            sequential_hits: default_sequential_hits(),
            probe_min_distinct: default_probe_min_distinct(),
            denied_ratio: default_denied_ratio(),
            adaptive_baseline: true,
            baseline_min_samples: default_baseline_min_samples(),
            baseline_sigma: default_baseline_sigma(),
            provenance: false,
            points: default_points(),
            max_entries: default_max_entries(),
            max_sessions: default_max_entries(),
            session_cookies: Vec::new(),
            id_query_params: Vec::new(),
            allow_actors: Vec::new(),
            endpoints: Vec::new(),
        }
    }
}

/// Per-endpoint BOLA override (from TOML `[[sites.<name>.api.bola.endpoints]]` or
/// OpenAPI `x-wafi-bola` extension).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BolaEndpointRule {
    pub path: String,
    #[serde(default)]
    pub method: Vec<String>,
    pub distinct_ids: Option<u64>,
    pub sequential_hits: Option<u64>,
    pub probe_min_distinct: Option<u64>,
    pub denied_ratio: Option<f64>,
    pub points: Option<f64>,
    pub mode: Option<Mode>,
}

fn default_true() -> bool {
    true
}
fn default_window_secs() -> u64 {
    300
}
fn default_distinct_ids() -> u64 {
    25
}
fn default_sequential_hits() -> u64 {
    8
}
fn default_probe_min_distinct() -> u64 {
    10
}
fn default_denied_ratio() -> f64 {
    0.5
}
fn default_baseline_min_samples() -> u64 {
    20
}
fn default_baseline_sigma() -> f64 {
    4.0
}
fn default_points() -> f64 {
    8.0
}
fn default_max_entries() -> usize {
    50_000
}

#[derive(Clone, Debug)]
enum EndpointPattern {
    Exact(String),
    Prefix(String),
}

#[derive(Clone, Debug)]
struct CompiledEndpointRule {
    pattern: EndpointPattern,
    methods: Vec<String>,
    distinct_ids: u64,
    sequential_hits: u64,
    probe_min_distinct: u64,
    denied_ratio: f64,
    points: f64,
    mode: Mode,
}

impl CompiledEndpointRule {
    fn matches(&self, method: &str, resource: &str) -> bool {
        let base_path = resource.split('?').next().unwrap_or(resource);
        let method_ok = self.methods.is_empty() || self.methods.iter().any(|m| m == method);
        let path_ok = match &self.pattern {
            EndpointPattern::Exact(e) => e == resource || e == base_path,
            EndpointPattern::Prefix(p) => resource.starts_with(p) || base_path.starts_with(p),
        };
        method_ok && path_ok
    }
}

/// Resolved caller identity for BOLA, Provenance, and Sequence tracking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActorIdentity {
    pub kind: &'static str,
    pub label: String,
    /// Process-local hash for in-memory table indexing.
    pub hash: u64,
    /// Deterministic cross-node SHA-256 hash for distributed Redis BOLA keys.
    pub cluster_hash: u64,
    /// Secondary session-cookie hashes populated only when conflicting session
    /// cookies appear on the same request, so attackers cannot evade active
    /// BOLA blocks or ProvenanceBloom checks by prepending a decoy cookie.
    pub alt_hashes: Vec<u64>,
    /// Name of a duplicated/conflicting session cookie detected on this request.
    pub duplicate_session_cookie: Option<String>,
    pub principal_id: Option<String>,
    pub ip: IpAddr,
}

impl ActorIdentity {
    /// Precedence: verified `Principal.id` → keyed hash of configured session
    /// cookie → `client_key(ip)` + optional `ja4`.
    pub fn resolve(
        principal_id: Option<&str>,
        cookie_header: Option<&str>,
        session_cookie_names: &[String],
        ip: IpAddr,
        ja4: Option<&str>,
    ) -> Self {
        let canonical = crate::security::ipset::client_key(ip);
        if let Some(pid) = principal_id.filter(|s| !s.is_empty()) {
            let parts: [&[u8]; 2] = [b"principal:", pid.as_bytes()];
            let hash = keyed_hash(&parts);
            let chash = cluster_hash(&parts);
            return Self {
                kind: "principal",
                label: format!("principal:{pid}"),
                hash,
                cluster_hash: chash,
                alt_hashes: Vec::new(),
                duplicate_session_cookie: None,
                principal_id: Some(pid.to_string()),
                ip: canonical,
            };
        }
        let mut alt_hashes = Vec::new();
        let mut duplicate_session_cookie = None;
        if let Some(raw_cookies) = cookie_header
            && !session_cookie_names.is_empty()
        {
            match find_session_cookies(raw_cookies, session_cookie_names) {
                SessionCookieMatch::Single(name, value) => {
                    let norm_name = name.to_ascii_lowercase();
                    let parts: [&[u8]; 4] =
                        [b"session:", norm_name.as_bytes(), b"=", value.as_bytes()];
                    let hash = keyed_hash(&parts);
                    let chash = cluster_hash(&parts);
                    return Self {
                        kind: "session",
                        label: format!("session:{norm_name}:{hash:016x}"),
                        hash,
                        cluster_hash: chash,
                        alt_hashes: Vec::new(),
                        duplicate_session_cookie: None,
                        principal_id: None,
                        ip: canonical,
                    };
                }
                SessionCookieMatch::Conflict {
                    conflict_name,
                    candidates,
                } => {
                    // Conflicting duplicate session cookies (same name with differing
                    // values or multiple configured session cookie names): fall back
                    // to the verified client IP so rotating a decoy cookie cannot
                    // mint fresh actor identities, while keeping head + tail distinct
                    // candidate hashes (including the last occurrence of every session
                    // cookie name for last-cookie-wins upstreams) in `alt_hashes`.
                    duplicate_session_cookie = Some(conflict_name.to_string());
                    let push_candidate = |alt: &mut Vec<u64>, name: &str, value: &str| {
                        let norm_name = name.to_ascii_lowercase();
                        let parts: [&[u8]; 4] =
                            [b"session:", norm_name.as_bytes(), b"=", value.as_bytes()];
                        let h = keyed_hash(&parts);
                        if !alt.contains(&h) {
                            alt.push(h);
                        }
                    };
                    // 1. Always retain the last occurrence per configured cookie name
                    //    so prepending arbitrary decoy cookies cannot evict the real
                    //    session authenticated by last-cookie-wins upstreams.
                    let mut seen_last_names: Vec<String> = Vec::new();
                    for &(name, value) in candidates.iter().rev() {
                        let norm = name.to_ascii_lowercase();
                        if !seen_last_names.contains(&norm) {
                            seen_last_names.push(norm);
                            push_candidate(&mut alt_hashes, name, value);
                        }
                    }
                    // 2. Also retain up to 8 distinct head and 8 distinct tail candidates.
                    let mut added_head = 0usize;
                    for &(name, value) in &candidates {
                        let before = alt_hashes.len();
                        push_candidate(&mut alt_hashes, name, value);
                        if alt_hashes.len() > before {
                            added_head += 1;
                            if added_head >= 8 {
                                break;
                            }
                        }
                    }
                    let mut added_tail = 0usize;
                    for &(name, value) in candidates.iter().rev() {
                        let before = alt_hashes.len();
                        push_candidate(&mut alt_hashes, name, value);
                        if alt_hashes.len() > before {
                            added_tail += 1;
                            if added_tail >= 8 {
                                break;
                            }
                        }
                    }
                }
                SessionCookieMatch::None => {}
            }
        }
        let ip_s = canonical.to_string();
        if let Some(fp) = ja4.filter(|s| !s.is_empty()) {
            let parts: [&[u8]; 4] = [b"ip_ja4:", ip_s.as_bytes(), b"|", fp.as_bytes()];
            let hash = keyed_hash(&parts);
            let chash = cluster_hash(&parts);
            Self {
                kind: "ip_ja4",
                label: format!("{ip_s}|{fp}"),
                hash,
                cluster_hash: chash,
                alt_hashes,
                duplicate_session_cookie,
                principal_id: None,
                ip: canonical,
            }
        } else {
            let parts: [&[u8]; 2] = [b"ip:", ip_s.as_bytes()];
            let hash = keyed_hash(&parts);
            let chash = cluster_hash(&parts);
            Self {
                kind: "ip",
                label: ip_s,
                hash,
                cluster_hash: chash,
                alt_hashes,
                duplicate_session_cookie,
                principal_id: None,
                ip: canonical,
            }
        }
    }
}

/// Join all `Cookie` headers from a `HeaderMap` using `; ` (with lossy UTF-8
/// so `obs-text` bytes never drop an entire header).
pub fn collect_cookie_header(headers: &wafi_http_types::HeaderMap) -> Option<String> {
    let mut joined = String::new();
    for v in headers.get_all(wafi_http_types::header::COOKIE) {
        let s = String::from_utf8_lossy(v.as_bytes());
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !joined.is_empty() {
            joined.push_str("; ");
        }
        joined.push_str(trimmed);
    }
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

enum SessionCookieMatch<'a> {
    None,
    Single(&'a str, &'a str),
    Conflict {
        conflict_name: &'a str,
        candidates: Vec<(&'a str, &'a str)>,
    },
}

fn find_session_cookies<'a>(header: &'a str, names: &[String]) -> SessionCookieMatch<'a> {
    let mut first: Option<(&'a str, &'a str)> = None;
    let mut conflict_name: Option<&'a str> = None;
    let mut candidates: Vec<(&'a str, &'a str)> = Vec::new();
    for part in header.split(';') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        if v.is_empty() || !names.iter().any(|w| w.eq_ignore_ascii_case(k)) {
            continue;
        }
        match first {
            None => {
                first = Some((k, v));
                candidates.push((k, v));
            }
            Some((fk, fv)) => {
                if !fk.eq_ignore_ascii_case(k) || fv != v {
                    if conflict_name.is_none() {
                        conflict_name = Some(k);
                    }
                    candidates.push((k, v));
                }
            }
        }
    }
    if let Some(cname) = conflict_name {
        SessionCookieMatch::Conflict {
            conflict_name: cname,
            candidates,
        }
    } else if let Some((k, v)) = first {
        SessionCookieMatch::Single(k, v)
    } else {
        SessionCookieMatch::None
    }
}

/// Extracted contract-level object access from a single HTTP request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectAccess {
    /// Canonical endpoint + slot template (e.g. `/v1/orders/{id}` or
    /// `/v1/progress?user_id={user_id}`).
    pub resource: String,
    pub method: String,
    /// Primary contract slot name (used for Object Provenance lookup).
    pub slot_name: String,
    /// Process-keyed primary hash of the object identifier (raw ID never kept).
    pub id_hash: u64,
    /// Secondary independent hash for Bloom double hashing.
    pub id_hash_alt: u64,
    /// Deterministic cross-node hash of the object identifier for Redis HLL sync.
    pub cluster_id_hash: u64,
    /// Parsed numeric ID (pure integer or `prefix_123` / `prefix-123`) for
    /// sequential-stepping detection.
    pub numeric_id: Option<u64>,
    /// True when the extracted object ID equals the caller's own `principal.id`.
    pub matches_principal: bool,
    /// Each ID the request names, the caller's own aside, for provenance.
    pub(crate) required: Vec<IssuedKeys>,
    /// More IDs than provenance looks up one by one.
    pub(crate) too_many_ids: bool,
    /// Whether the session had not been issued the ID when the request
    /// arrived. The response usually names the object asked for, so this is
    /// judged before it is read; `None`: judged when observed.
    pub unissued: Option<bool>,
}

/// Return the ASCII-digit slice if `raw` is an unsigned or `'+'`-signed non-empty decimal integer.
#[inline]
fn unsigned_ascii_digits(raw: &str) -> Option<&str> {
    let digits = raw.strip_prefix('+').unwrap_or(raw);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(digits)
    } else {
        None
    }
}

/// Strip optional leading `'+'` and leading `'0'`s from ASCII-digit numeric object IDs
/// so signed/padded integers (`"+101"`, `"+000101"`, `"000...101"`) canonicalize to `"101"`.
fn canonicalize_object_id(raw: &str) -> &str {
    if let Some(digits) = unsigned_ascii_digits(raw) {
        let trimmed = digits.trim_start_matches('0');
        if trimmed.is_empty() { "0" } else { trimmed }
    } else {
        raw
    }
}

#[inline]
fn object_id_matches_principal(principal_id: Option<&str>, raw: &str, canon: &str) -> bool {
    principal_id.is_some_and(|pid| {
        pid == raw || (unsigned_ascii_digits(pid).is_some() && canonicalize_object_id(pid) == canon)
    })
}

pub(crate) fn parse_numeric_object_id(raw: &str) -> Option<u64> {
    if let Some(digits) = unsigned_ascii_digits(raw) {
        let trimmed = digits.trim_start_matches('0');
        let canon = if trimmed.is_empty() { "0" } else { trimmed };
        return canon.parse::<u64>().ok();
    }
    if let Some((prefix, suffix)) = raw.rsplit_once(['_', '-', ':'])
        && !prefix.is_empty()
        && prefix.len() <= 16
        && prefix.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
        && let Some(digits) = unsigned_ascii_digits(suffix)
    {
        let trimmed = digits.trim_start_matches('0');
        let canon = if trimmed.is_empty() { "0" } else { trimmed };
        return canon.parse::<u64>().ok();
    }
    None
}

fn is_prefixed_object_segment(segment: &str) -> bool {
    if let Some((prefix, suffix)) = segment.rsplit_once(['_', '-']) {
        !prefix.is_empty()
            && prefix.len() <= 16
            && prefix.bytes().all(|b| b.is_ascii_alphabetic())
            && unsigned_ascii_digits(suffix).is_some()
    } else {
        false
    }
}

/// Extract an [`ObjectAccess`] purely from a matched contract [`Operation`]'s
/// declared `object_slots`, falling back to structural path templates and
/// learned/configured query ID slots only when no contract operation exists.
pub fn extract_object_access(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    operation: Option<&Operation>,
    principal_id: Option<&str>,
    extra_query_params: &[String],
) -> Option<ObjectAccess> {
    let method_up = method.to_ascii_uppercase();
    // Canonicalize trailing slashes so `/v1/orders/123` and `/v1/orders/123/`
    // map to the exact same BOLA resource bucket.
    let trimmed_path = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };

    // 1. Contract-native extraction (zero parameter-name guessing!).
    if let Some(op) = operation {
        if !op.object_slots.is_empty() {
            let segs: Vec<&str> = trimmed_path.split('/').skip(1).collect();
            let mut slot_names: Vec<&str> = Vec::new();
            let mut owned_vals: Vec<(String, String)> = Vec::new();
            let mut last_numeric: Option<u64> = None;
            let mut any_val = false;
            let mut all_match_principal = principal_id.is_some();
            let mut query_suffix = String::new();
            let mut required = Required::default();

            for slot in &op.object_slots {
                let vals: Vec<String> = match slot.location {
                    ParamLocation::Path => slot
                        .path_index
                        .and_then(|i| segs.get(i).copied())
                        .map(|s| vec![s.to_string()])
                        .unwrap_or_default(),
                    ParamLocation::Query => find_query_values(query, &slot.name),
                    ParamLocation::Header => headers
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case(&slot.name))
                        .map(|(_, v)| v.trim().to_string())
                        .collect(),
                    ParamLocation::Cookie => headers
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                        .flat_map(|(_, raw)| {
                            raw.split(';').filter_map(|part| {
                                let (ck, cv) = part.trim().split_once('=')?;
                                if ck.trim().eq_ignore_ascii_case(&slot.name) {
                                    Some(cv.trim().to_string())
                                } else {
                                    None
                                }
                            })
                        })
                        .collect(),
                };
                let mut slot_matched = false;
                for val in vals {
                    if val.is_empty() {
                        continue;
                    }
                    let canon = canonicalize_object_id(&val);
                    if !slot_matched {
                        slot_names.push(&slot.name);
                        if slot.location == ParamLocation::Query {
                            if query_suffix.is_empty() {
                                query_suffix.push('?');
                            } else {
                                query_suffix.push('&');
                            }
                            query_suffix.push_str(&slot.name);
                            query_suffix.push_str("={");
                            query_suffix.push_str(&slot.name);
                            query_suffix.push('}');
                        }
                        slot_matched = true;
                    }
                    if let Some(n) = parse_numeric_object_id(canon) {
                        last_numeric = Some(n);
                    }
                    if !object_id_matches_principal(principal_id, &val, canon) {
                        all_match_principal = false;
                        let after = slot
                            .path_index
                            .and_then(|i| i.checked_sub(1))
                            .and_then(|i| segs.get(i).copied());
                        required.push(&slot.name, after, canon);
                    }
                    any_val = true;
                    owned_vals.push((slot.name.clone(), canon.to_string()));
                }
            }

            if any_val {
                let mut hash_parts: Vec<&[u8]> = Vec::with_capacity(owned_vals.len() * 3);
                for (name, val) in &owned_vals {
                    hash_parts.push(name.as_bytes());
                    hash_parts.push(b"=");
                    hash_parts.push(val.as_bytes());
                }
                let primary_slot = slot_names.last().copied().unwrap_or("id").to_string();
                let resource = format!("{}{}", op.template, query_suffix);
                return Some(ObjectAccess {
                    resource,
                    method: method_up,
                    slot_name: primary_slot,
                    id_hash: keyed_hash(&hash_parts),
                    id_hash_alt: keyed_hash_alt(&hash_parts),
                    cluster_id_hash: cluster_hash(&hash_parts),
                    numeric_id: last_numeric,
                    matches_principal: all_match_principal,
                    required: required.keys,
                    too_many_ids: required.overflow,
                    unissued: None,
                });
            }
        }
        // Operation exists in the contract and declares NO object slots: do not
        // invent heuristic BOLA tracking on non-object endpoints!
        return None;
    }

    // 2. Zero-spec learning/discovery fallback: structural path segments
    //    (`{id}`, `{uuid}`, `{hex}`, `{token}`, or `prefix_123`).
    let mut built_template = String::with_capacity(trimmed_path.len());
    let mut hash_parts: Vec<&[u8]> = Vec::new();
    let mut last_numeric: Option<u64> = None;
    let mut all_match_principal = principal_id.is_some();
    let mut required = Required::default();
    let mut previous = None;
    for seg in trimmed_path.split('/').skip(1) {
        built_template.push('/');
        let t = template_segment(seg);
        if t != seg || is_prefixed_object_segment(seg) {
            let placeholder = if t != seg { t } else { "{id}" };
            let canon = canonicalize_object_id(seg);
            built_template.push_str(placeholder);
            hash_parts.push(b"id");
            hash_parts.push(b"=");
            hash_parts.push(canon.as_bytes());
            if let Some(n) = parse_numeric_object_id(canon) {
                last_numeric = Some(n);
            }
            if !object_id_matches_principal(principal_id, seg, canon) {
                all_match_principal = false;
                required.push("id", previous, canon);
            }
            previous = None;
        } else {
            built_template.push_str(seg);
            previous = Some(seg);
        }
    }
    if built_template.is_empty() {
        built_template.push('/');
    }
    if !hash_parts.is_empty() {
        return Some(ObjectAccess {
            resource: built_template,
            method: method_up,
            slot_name: "id".to_string(),
            id_hash: keyed_hash(&hash_parts),
            id_hash_alt: keyed_hash_alt(&hash_parts),
            cluster_id_hash: cluster_hash(&hash_parts),
            numeric_id: last_numeric,
            matches_principal: all_match_principal,
            required: required.keys,
            too_many_ids: required.overflow,
            unissued: None,
        });
    }

    // 3. Zero-spec fallback for explicitly configured query object IDs.
    if !query.is_empty() && !extra_query_params.is_empty() {
        let base = template(trimmed_path);
        for param in extra_query_params {
            let vals: Vec<String> = find_query_values(query, param)
                .into_iter()
                .filter(|v| !v.is_empty())
                .collect();
            if !vals.is_empty() {
                let norm = param.to_ascii_lowercase();
                let mut hash_parts: Vec<&[u8]> = Vec::with_capacity(vals.len() * 3);
                let mut last_num = None;
                let mut all_match = principal_id.is_some();
                let mut required = Required::default();
                for val in &vals {
                    let canon = canonicalize_object_id(val);
                    hash_parts.push(norm.as_bytes());
                    hash_parts.push(b"=");
                    hash_parts.push(canon.as_bytes());
                    if let Some(n) = parse_numeric_object_id(canon) {
                        last_num = Some(n);
                    }
                    if !object_id_matches_principal(principal_id, val, canon) {
                        all_match = false;
                        required.push(&norm, None, canon);
                    }
                }
                let id_hash = keyed_hash(&hash_parts);
                let id_hash_alt = keyed_hash_alt(&hash_parts);
                let cluster_id_hash = cluster_hash(&hash_parts);
                return Some(ObjectAccess {
                    resource: format!("{base}?{norm}={{{norm}}}"),
                    method: method_up,
                    slot_name: norm,
                    id_hash,
                    id_hash_alt,
                    cluster_id_hash,
                    numeric_id: last_num,
                    matches_principal: all_match,
                    required: required.keys,
                    too_many_ids: required.overflow,
                    unissued: None,
                });
            }
        }
    }

    None
}

/// Percent-decode a single query parameter name or value (`%XX` and `+` -> ` `)
/// without re-splitting on `&`.
pub(crate) fn decode_query_component(raw: &str) -> String {
    if !raw.contains('%') && !raw.contains('+') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| -> Option<u8> {
                    match b {
                        b'0'..=b'9' => Some(b - b'0'),
                        b'a'..=b'f' => Some(b - b'a' + 10),
                        b'A'..=b'F' => Some(b - b'A' + 10),
                        _ => None,
                    }
                };
                if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_query_values(query: &str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        if let Some((raw_k, raw_v)) = pair.split_once('=') {
            let k = decode_query_component(raw_k);
            if k.eq_ignore_ascii_case(name) {
                out.push(decode_query_component(raw_v));
            }
        }
    }
    out
}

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

/// Online Welford mean/variance tracker for one endpoint's per-actor distinct
/// IDs per window (used for adaptive outlier detection).
#[derive(Clone, Debug, Default)]
pub struct EndpointBaseline {
    samples: u64,
    mean: f64,
    m2: f64,
}

impl EndpointBaseline {
    pub fn record(&mut self, distinct_ids: u64) {
        let x = distinct_ids as f64;
        self.samples = self.samples.saturating_add(1);
        let n = self.samples as f64;
        let delta = x - self.mean;
        self.mean += delta / n;
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    pub fn samples(&self) -> u64 {
        self.samples
    }

    pub fn mean(&self) -> f64 {
        self.mean
    }

    pub fn std_dev(&self) -> f64 {
        if self.samples < 2 {
            0.0
        } else {
            (self.m2 / (self.samples - 1) as f64).max(0.0).sqrt()
        }
    }

    /// Adaptive outlier ceiling: `max(mean + sigma * max(std, 1.0), mean * 3.0, 4.0)`.
    pub fn outlier_threshold(&self, min_samples: u64, sigma: f64) -> Option<u64> {
        if self.samples < min_samples {
            return None;
        }
        let std = self.std_dev().max(1.0);
        let bound = (self.mean + sigma * std)
            .max(self.mean * 3.0)
            .max(4.0)
            .ceil() as u64;
        Some(bound)
    }
}

/// Distinct IDs an entry counts exactly before it relies on the sketch.
const EXACT_IDS: usize = 32;

/// The distinct IDs of one window. The sketch alone would let a threshold of
/// 5 pass 5 IDs about one time in seven (two of them sharing a register).
#[derive(Clone, Debug, Default)]
struct Distinct {
    /// Up to `EXACT_IDS + 1`: one more than that means "ask the sketch".
    first: Vec<u32>,
    sketch: MiniHll,
}

impl Distinct {
    fn insert(&mut self, hash: u64) {
        self.sketch.insert_hash(hash);
        let short = (hash >> 32) as u32;
        if self.first.len() <= EXACT_IDS && !self.first.contains(&short) {
            self.first.push(short);
        }
    }

    fn count(&self) -> u64 {
        let first = self.first.len() as u64;
        if first <= EXACT_IDS as u64 {
            first
        } else {
            first.max(self.sketch.estimate())
        }
    }

    fn clear(&mut self) {
        self.first.clear();
        self.sketch.clear();
    }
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

    /// Record a successful (`2xx`/`3xx`) visit to `op_id` for `actor`.
    pub fn record_visit(&self, actor: &ActorIdentity, op_id: u16, now: u64) {
        let window_end = now.saturating_add(self.config.window_secs.max(1) * 4);
        if !self.sessions.contains_key(&actor.hash)
            && self.sessions.len() >= self.config.max_sessions
        {
            self.evict_one_session(now);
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
            self.evict_one_session(now);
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
    pub fn record_issued_from_json(
        &self,
        actor: &ActorIdentity,
        field_names: &[String],
        json_body: &[u8],
        now: u64,
    ) {
        if !self.config.provenance || field_names.is_empty() || json_body.is_empty() {
            return;
        }
        let Ok(val) = wafi_common::json::from_slice::<Value>(json_body) else {
            return;
        };
        let names: std::collections::BTreeSet<String> =
            field_names.iter().map(|f| fold_id_name(f)).collect();
        let mut extracted: Vec<(String, String)> = Vec::new();
        collect_json_id_values(&val, &names, 0, &mut extracted, 256);
        if extracted.is_empty() {
            return;
        }
        let window_end = now.saturating_add(self.config.window_secs.max(1) * 4);
        if !self.sessions.contains_key(&actor.hash)
            && self.sessions.len() >= self.config.max_sessions
        {
            self.evict_one_session(now);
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
        for (slot, id_val) in extracted {
            let canon = canonicalize_object_id(&id_val);
            sess.provenance.insert_object(&slot, canon.as_bytes());
            sess.issued_count = sess.issued_count.saturating_add(1);
        }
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
        if !self.config.provenance
            || (access.required.is_empty() && !access.too_many_ids)
            || self.is_allowlisted(actor)
        {
            return false;
        }
        for hash in std::iter::once(actor.hash).chain(actor.alt_hashes.iter().copied()) {
            let Some(sess) = self.sessions.get(&hash) else {
                continue;
            };
            if sess.window_end <= now || sess.issued_count == 0 {
                continue;
            }
            let issued = |keys: &IssuedKeys| {
                keys.iter()
                    .flatten()
                    .any(|&(h1, h2)| sess.provenance.contains_pair(h1, h2))
            };
            if access.too_many_ids || !access.required.iter().all(issued) {
                return true;
            }
        }
        false
    }

    /// Seed or update an endpoint's normal per-actor baseline (also called
    /// automatically whenever a non-alerted actor window rolls over!).
    pub fn record_baseline_sample(&self, method: &str, resource: &str, distinct_ids: u64) {
        if self.baselines.len() >= 4096 {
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

    fn evict_one_entry(&self, now: u64) {
        let mut expired: Option<(u64, String)> = None;
        let mut victim: Option<((u64, String), u64)> = None;
        for e in self.entries.iter() {
            if e.window_end <= now {
                expired = Some(e.key().clone());
                break;
            }
            if !e.alerted && !e.blocked {
                let score = e.total;
                if victim.as_ref().is_none_or(|(_, best)| score < *best) {
                    victim = Some((e.key().clone(), score));
                    if score <= 1 {
                        break;
                    }
                }
            }
        }
        if let Some(k) = expired.or_else(|| victim.map(|(k, _)| k)) {
            self.entries.remove(&k);
            self.evictions_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn evict_one_session(&self, now: u64) {
        let mut victim: Option<u64> = None;
        for s in self.sessions.iter() {
            if s.window_end <= now {
                victim = Some(*s.key());
                break;
            }
            if victim.is_none() {
                victim = Some(*s.key());
            }
        }
        if let Some(k) = victim {
            self.sessions.remove(&k);
        }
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
            if self.baselines.len() < 4096 || self.baselines.contains_key(&res_key) {
                self.baselines
                    .entry(res_key)
                    .or_default()
                    .record(sample.min(cap));
            }
        }
        self.sessions.retain(|_, s| s.window_end > now);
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

fn compile_endpoint_rule(
    ep: &BolaEndpointRule,
    base: &BolaConfig,
) -> anyhow::Result<CompiledEndpointRule> {
    if ep.path.is_empty() {
        bail!("api.bola.endpoints: path cannot be empty");
    }
    let distinct_ids = ep.distinct_ids.unwrap_or(base.distinct_ids);
    let sequential_hits = ep.sequential_hits.unwrap_or(base.sequential_hits);
    let probe_min_distinct = ep.probe_min_distinct.unwrap_or(base.probe_min_distinct);
    let denied_ratio = ep.denied_ratio.unwrap_or(base.denied_ratio);
    let points = ep.points.unwrap_or(base.points);
    ensure!(
        distinct_ids >= 2 && sequential_hits >= 2 && probe_min_distinct >= 2,
        "api.bola.endpoints {}: thresholds must be at least 2",
        ep.path
    );
    ensure!(
        denied_ratio.is_finite() && (0.0..=1.0).contains(&denied_ratio),
        "api.bola.endpoints {}: denied_ratio must be in 0.0..=1.0",
        ep.path
    );
    ensure!(
        points.is_finite() && points >= 0.0,
        "api.bola.endpoints {}: points must be 0 or more",
        ep.path
    );
    let pattern = match ep.path.strip_suffix('*') {
        Some(prefix) => EndpointPattern::Prefix(prefix.to_string()),
        None => EndpointPattern::Exact(ep.path.clone()),
    };
    Ok(CompiledEndpointRule {
        pattern,
        methods: ep.method.iter().map(|m| m.to_ascii_uppercase()).collect(),
        distinct_ids,
        sequential_hits,
        probe_min_distinct,
        denied_ratio,
        points,
        mode: ep.mode.unwrap_or(base.mode),
    })
}

/// Bounded recursive extraction of scalar ID values for named contract slots
/// from a JSON response body (capped at depth 8 and `limit` values).
fn collect_json_id_values(
    value: &Value,
    field_names: &std::collections::BTreeSet<String>,
    depth: usize,
    out: &mut Vec<(String, String)>,
    limit: usize,
) {
    if depth >= 8 || out.len() >= limit {
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter() {
                if out.len() >= limit {
                    return;
                }
                if k.len() <= 128 && field_names.contains(&fold_id_name(k)) {
                    match v {
                        Value::String(s) if !s.is_empty() && s.len() <= 128 => {
                            out.push((k.clone(), s.clone()));
                        }
                        Value::Number(n) => {
                            out.push((k.clone(), n.to_string()));
                        }
                        _ => {}
                    }
                }
                if matches!(v, Value::Object(_) | Value::Array(_)) {
                    collect_json_id_values(v, field_names, depth + 1, out, limit);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if out.len() >= limit {
                    return;
                }
                collect_json_id_values(item, field_names, depth + 1, out, limit);
            }
        }
        _ => {}
    }
}
