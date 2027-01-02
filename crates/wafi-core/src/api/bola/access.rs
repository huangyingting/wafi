//! Who asks for which object: the actor's identity and the object IDs a
//! request names.

use super::super::Operation;
use super::super::ParamLocation;
use super::super::template;
use super::super::template_segment;
use super::cluster_hash;
use super::keyed_hash;
use super::keyed_hash_alt;
use std::net::IpAddr;
use wafi_common::json::Value;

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

pub(super) fn issued_pair(folded_name: &str, value: &[u8]) -> (u64, u64) {
    let parts: [&[u8]; 3] = [folded_name.as_bytes(), b"=", value];
    (keyed_hash(&parts), keyed_hash_alt(&parts))
}

/// The hashes one requested ID may have been issued under; any one will do.
pub(crate) type IssuedKeys = [Option<(u64, u64)>; 3];

/// More IDs in one request than are looked up one by one: the request counts
/// as naming an unissued one.
pub(super) const MAX_REQUIRED_IDS: usize = 256;

/// The longest resource and method an access is counted under: the trackers
/// keep them per caller, and both are the client's.
const MAX_RESOURCE: usize = 512;
const MAX_METHOD: usize = 32;

fn bounded_resource(mut resource: String) -> String {
    resource.truncate(resource.floor_char_boundary(MAX_RESOURCE));
    resource
}

/// The IDs a request names that the session must have been issued.
#[derive(Default)]
pub(super) struct Required {
    pub(super) keys: Vec<IssuedKeys>,
    pub(super) overflow: bool,
}

impl Required {
    /// `name` is the parameter's, `after` the literal path segment before a
    /// path parameter. A response's plain `id` names any of them.
    pub(super) fn push(&mut self, name: &str, after: Option<&str>, value: &str) {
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

pub(super) enum SessionCookieMatch<'a> {
    None,
    Single(&'a str, &'a str),
    Conflict {
        conflict_name: &'a str,
        candidates: Vec<(&'a str, &'a str)>,
    },
}

pub(super) fn find_session_cookies<'a>(
    header: &'a str,
    names: &[String],
) -> SessionCookieMatch<'a> {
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
pub(super) fn unsigned_ascii_digits(raw: &str) -> Option<&str> {
    let digits = raw.strip_prefix('+').unwrap_or(raw);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(digits)
    } else {
        None
    }
}

/// Strip optional leading `'+'` and leading `'0'`s from ASCII-digit numeric object IDs
/// so signed/padded integers (`"+101"`, `"+000101"`, `"000...101"`) canonicalize to `"101"`.
pub(super) fn canonicalize_object_id(raw: &str) -> &str {
    if let Some(digits) = unsigned_ascii_digits(raw) {
        let trimmed = digits.trim_start_matches('0');
        if trimmed.is_empty() { "0" } else { trimmed }
    } else {
        raw
    }
}

#[inline]
pub(super) fn object_id_matches_principal(
    principal_id: Option<&str>,
    raw: &str,
    canon: &str,
) -> bool {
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

pub(super) fn is_prefixed_object_segment(segment: &str) -> bool {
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
    let method_up = method[..method.floor_char_boundary(MAX_METHOD)].to_ascii_uppercase();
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
            resource: bounded_resource(built_template),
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
                    resource: bounded_resource(format!("{base}?{norm}={{{norm}}}")),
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

pub(super) fn find_query_values(query: &str, name: &str) -> Vec<String> {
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

/// Bounded recursive extraction of scalar ID values for named contract slots
/// from a JSON response body (capped at depth 8 and `limit` values).
pub(super) fn collect_json_id_values(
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
