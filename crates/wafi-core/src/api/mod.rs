//! Unified Contract-Driven API Security Engine (`[sites.<name>.api]`, Issues #57,
//! #82, #141, #149, #169; see `docs/security/api-contract.md`).
//!
//! Compiles an OpenAPI 3.x specification (or a traffic-learned draft from
//! [`Inventory`]) into one immutable `ApiContract` (`Spec`):
//! - `PathTrie`: O(path depth) literal-before-parameter routing trie (no regex
//!   backtracking on the request path).
//! - `AuthContract` + `ClaimBinding`: OpenAPI `security` / scopes (API2 & BFLA
//!   API5) and `x-wafi-bind` 1-shot identity-to-object claim binding (API1).
//! - Typed `path` / `query` / `header` / `cookie` parameter validation (#141)
//!   and **Parameter Location Conflict** detection (BOLA pollution).
//! - Request/Response JSON Schema + BOPLA `readOnly` (Mass Assignment) and
//!   `writeOnly` (Excessive Data Exposure) checks (API3 / #82).
//! - Four-state lifecycle reconciliation (`documented_active`, `drifted`,
//!   `shadow`, `zombie` via `deprecated: true`, inactivity TTL, or legacy
//!   `/v1` vs active `/v2` coexistence), Auth Posture regression detection,
//!   OpenAPI Patch export, and reload-free virtual-patch regex generation.
//! - Contract-native [`bola::BolaTracker`] (64B `MiniHll` + online per-endpoint
//!   baseline + sequential stepping + `401/403/404` probing + per-session
//!   `ProvenanceBloom` + `Sequence` bitmask).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use wafi_common::current::CurrentOption;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::sharded::ShardedMap;

pub mod bola;
pub mod generic;
pub mod protocols;
pub mod sensitive;

pub use bola::{
    ActorIdentity, BolaAlert, BolaBlock, BolaConfig, BolaEndpointRule, BolaReason, BolaSeverity,
    BolaTracker, EndpointBaseline, MiniHll, ObjectAccess, ProvenanceBloom, collect_cookie_header,
    extract_object_access,
};
pub use protocols::{
    GraphQlGuard, GraphQlRefusal, GraphQlSiteConfig, GrpcGuard, GrpcRefusal, GrpcSiteConfig,
};
pub use sensitive::{
    ExcessiveDataAlert, ResponseScanOutcome, SensitiveDataConfig, SensitiveDataMode,
    SensitiveDataScanner, SensitiveFieldHit, SensitiveScanResult, is_json_content_type,
    is_ndjson_content_type,
};
pub use wafi_inspect::graphql::GraphQlConfig;
pub use wafi_inspect::protobuf::{DescriptorSet, GrpcConfig};

pub use crate::mode::Mode;

/// Orthogonal contract deviation classes emitted by the unified API engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviationKind {
    UnknownEndpoint,
    DeprecatedOrZombie,
    AuthViolation,
    BflaScopeViolation,
    ClaimBindingMismatch,
    ParamLocationConflict,
    ParamValidation,
    SchemaDrift,
    ReadOnlyMassAssignment,
    WriteOnlyDataExposure,
    SequenceViolation,
    AuthPostureRegression,
    BolaAnomaly,
    /// Contract-free: a JSON Web Token without a signature (`generic`).
    UnsignedToken,
    /// Contract-free: a header only an authenticating proxy sets, from a
    /// client (`generic`).
    TrustedHeaderSpoofing,
    /// Contract-free: a write without credentials granting a privileged
    /// role (`generic`).
    AnonymousPrivilegeWrite,
}

impl DeviationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownEndpoint => "unknown_endpoint",
            Self::DeprecatedOrZombie => "deprecated_or_zombie",
            Self::AuthViolation => "auth_violation",
            Self::BflaScopeViolation => "bfla_scope_violation",
            Self::ClaimBindingMismatch => "claim_binding_mismatch",
            Self::ParamLocationConflict => "param_location_conflict",
            Self::ParamValidation => "param_validation",
            Self::SchemaDrift => "schema_drift",
            Self::ReadOnlyMassAssignment => "read_only_mass_assignment",
            Self::WriteOnlyDataExposure => "write_only_data_exposure",
            Self::SequenceViolation => "sequence_violation",
            Self::AuthPostureRegression => "auth_posture_regression",
            Self::BolaAnomaly => "bola_anomaly",
            Self::UnsignedToken => "unsigned_token",
            Self::TrustedHeaderSpoofing => "trusted_header_spoofing",
            Self::AnonymousPrivilegeWrite => "anonymous_privilege_write",
        }
    }

    /// Whether the kind comes from a check that needs no contract
    /// ([`generic`]).
    pub fn is_contract_free(self) -> bool {
        matches!(
            self,
            Self::UnsignedToken | Self::TrustedHeaderSpoofing | Self::AnonymousPrivilegeWrite
        )
    }

    /// The `error` of the JSON answer refusing a request for it.
    pub fn refusal_text(self) -> &'static str {
        if self.is_contract_free() {
            "request refused by the API protection"
        } else {
            "request not in the API description"
        }
    }

    /// Default reputation signal for this deviation kind.
    pub fn signal(self) -> &'static str {
        match self {
            Self::ClaimBindingMismatch | Self::ParamLocationConflict | Self::BolaAnomaly => {
                "bola_suspect"
            }
            Self::AuthViolation | Self::UnsignedToken | Self::TrustedHeaderSpoofing => {
                "auth_failure"
            }
            _ => "api_violation",
        }
    }
}

/// A structured deviation from the compiled `ApiContract`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContractDeviation {
    pub kind: DeviationKind,
    pub status: u16,
    pub reason: String,
    pub signal: &'static str,
}

impl ContractDeviation {
    pub fn new(kind: DeviationKind, status: u16, reason: impl Into<String>) -> Self {
        Self {
            kind,
            status,
            reason: reason.into(),
            signal: kind.signal(),
        }
    }

    pub fn into_violation(self) -> Violation {
        Violation {
            status: self.status,
            reason: self.reason,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// Record and learn the endpoints clients call.
    #[serde(default)]
    pub discover: bool,
    /// OpenAPI 3 description (YAML or JSON) requests are held to.
    pub openapi: Option<PathBuf>,
    /// `off`, `detect` (default) or `block`: what a contract deviation does
    /// (per kind: `policy`); `off` turns the site's API protection off,
    /// BOLA, sensitive data, GraphQL and gRPC included.
    #[serde(default)]
    pub mode: Mode,
    /// Endpoints discovery keeps at most.
    #[serde(default = "default_max")]
    pub max_endpoints: usize,
    /// Seconds of inactivity before a documented or previously-seen endpoint
    /// is classified as `zombie` (default 30 days).
    #[serde(default = "default_zombie_after_secs")]
    pub zombie_after_secs: u64,
    /// Minimum observed calls before an undeclared endpoint surfaces as `shadow`.
    #[serde(default = "default_one")]
    pub shadow_min_calls: u64,
    /// Minimum distinct client sources before an undeclared endpoint surfaces as `shadow`.
    #[serde(default = "default_one")]
    pub shadow_min_sources: u64,
    /// Require a gateway-verified `Principal` for OpenAPI `security` checks
    /// (`true` by default: never trust unverified client auth headers).
    #[serde(default = "default_true")]
    pub require_verified_principal: bool,
    /// Fine-grained per-deviation enforcement overrides (`off | detect | block`).
    #[serde(default)]
    pub policy: BTreeMap<DeviationKind, Mode>,
    /// Inline custom API endpoints (`[[sites.<name>.api.endpoints]]`) merged into the
    /// site's OpenAPI contract (works standalone or alongside `schema`).
    #[serde(default)]
    pub endpoints: Vec<CustomEndpointSpec>,
    /// Contract-native BOLA / Provenance / Sequence tracker (`[sites.<name>.api.bola]`).
    #[serde(default)]
    pub bola: Option<BolaConfig>,
    /// JSON response sensitive-data (PII/secrets) scanning & excessive data
    /// exposure detection (`[sites.<name>.api.sensitive_data]`, Issue #82).
    #[serde(default)]
    pub sensitive_data: Option<SensitiveDataConfig>,
    /// GraphQL deep protocol protection (`[sites.<name>.api.graphql]`, Issue #151).
    #[serde(default)]
    pub graphql: Option<GraphQlSiteConfig>,
    /// gRPC / Protobuf deep protocol protection (`[sites.<name>.api.grpc]`, Issue #151).
    #[serde(default)]
    pub grpc: Option<GrpcSiteConfig>,
}

impl ApiConfig {
    /// The files it names (the OpenAPI description, the gRPC descriptor
    /// set).
    pub fn files(&self) -> impl Iterator<Item = &Path> {
        self.openapi
            .as_deref()
            .into_iter()
            .chain(self.grpc.as_ref().and_then(|g| g.descriptor_set.as_deref()))
    }

    /// A digest of the files it names as they are now (a missing file
    /// counts as one state).
    fn files_digest(&self) -> [u8; 32] {
        let mut all = Vec::new();
        for file in self.files() {
            match std::fs::read(file) {
                Ok(bytes) => {
                    all.push(1);
                    all.extend_from_slice(&wafi_common::sha256::Sha256::digest(&bytes));
                }
                Err(_) => all.push(0),
            }
        }
        wafi_common::sha256::Sha256::digest(&all)
    }
}

/// Where a site's runtime contract edits are kept
/// (`<state_dir>/api-contracts/<site>.json`).
pub fn persist_path(state_dir: Option<&Path>, site: &str) -> Option<PathBuf> {
    let safe_name: String = site
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    state_dir.map(|dir| dir.join("api-contracts").join(format!("{safe_name}.json")))
}

/// Contract edit files in `<state_dir>/api-contracts/` that belong to no
/// site in `sites` (a site renamed or removed: its edits stay under the old
/// name and the site starts afresh), in name order.
pub fn orphaned_contract_files<'a>(
    state_dir: &Path,
    sites: impl IntoIterator<Item = &'a str>,
) -> Vec<PathBuf> {
    let owned: std::collections::HashSet<PathBuf> = sites
        .into_iter()
        .filter_map(|site| persist_path(Some(state_dir), site))
        .collect();
    let Ok(entries) = std::fs::read_dir(state_dir.join("api-contracts")) else {
        return Vec::new();
    };
    let mut orphans: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json") && !owned.contains(p))
        .collect();
    orphans.sort();
    orphans
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            discover: false,
            openapi: None,
            mode: Mode::Detect,
            max_endpoints: default_max(),
            zombie_after_secs: default_zombie_after_secs(),
            shadow_min_calls: 1,
            shadow_min_sources: 1,
            require_verified_principal: true,
            policy: BTreeMap::new(),
            endpoints: Vec::new(),
            bola: None,
            sensitive_data: None,
            graphql: None,
            grpc: None,
        }
    }
}

/// Custom parameter definition for inline `[[sites.<name>.api.endpoints]]` or runtime
/// `POST /admin/v1/api/endpoints`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CustomParamSpec {
    pub name: String,
    /// `"path"` | `"query"` | `"header"` | `"cookie"` (default `"query"`).
    #[serde(default = "default_query_loc")]
    pub r#in: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub schema: Option<Value>,
    #[serde(default)]
    pub object_id: Option<bool>,
    #[serde(default)]
    pub pagination: bool,
    #[serde(default)]
    pub bind: Option<String>,
    #[serde(default)]
    pub bind_bypass_scopes: Vec<String>,
}

fn default_query_loc() -> String {
    "query".to_string()
}

/// Per-endpoint BOLA override for [`CustomEndpointSpec`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CustomBolaSpec {
    #[serde(default)]
    pub distinct_ids: Option<u64>,
    #[serde(default)]
    pub sequential_hits: Option<u64>,
    #[serde(default)]
    pub probe_min_distinct: Option<u64>,
    #[serde(default)]
    pub denied_ratio: Option<f64>,
    #[serde(default)]
    pub points: Option<f64>,
    #[serde(default)]
    pub mode: Option<Mode>,
}

/// Declarative custom API endpoint compiled into standard OpenAPI 3.0.3 so it
/// flows through the exact same `Spec` / `PathTrie` / BOLA pipeline.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CustomEndpointSpec {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub auth_required: Option<bool>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub deprecated: bool,
    #[serde(default)]
    pub parameters: Vec<CustomParamSpec>,
    #[serde(default)]
    pub request_body_schema: Option<Value>,
    #[serde(default)]
    pub request_body_required: bool,
    #[serde(default)]
    pub content_types: Vec<String>,
    #[serde(default)]
    pub response_statuses: Vec<String>,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub bola: Option<CustomBolaSpec>,
    /// Optional raw OpenAPI operation JSON (used as base before applying fields above).
    #[serde(default)]
    pub openapi_operation: Option<Value>,
}

impl CustomEndpointSpec {
    /// Convert this custom endpoint into a validated `(method_lower, path, operation_json)`
    /// OpenAPI 3.0.3 entry.
    pub fn to_openapi_operation(&self) -> anyhow::Result<(String, String, Value)> {
        let method = self.method.trim().to_ascii_lowercase();
        if !METHODS.contains(&method.as_str()) {
            bail!("unsupported HTTP method {:?}", self.method);
        }
        let path = self.path.trim().to_string();
        if !path.starts_with('/') {
            bail!("endpoint path {path:?} must start with '/'");
        }
        let mut op = match &self.openapi_operation {
            Some(v) if v.is_object() => v.clone(),
            Some(_) => bail!("openapi_operation must be a JSON object"),
            None => json!({}),
        };
        if self.deprecated {
            op["deprecated"] = json!(true);
        }
        match self.auth_required {
            Some(false) => {
                op["security"] = json!([]);
            }
            Some(true) => {
                op["security"] = json!([{"customAuth": self.scopes}]);
            }
            None => {}
        }
        if !self.parameters.is_empty() {
            let mut params = op
                .get("parameters")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for p in &self.parameters {
                if p.name.trim().is_empty() {
                    bail!("parameter name cannot be empty");
                }
                let loc = p.r#in.trim().to_ascii_lowercase();
                if !matches!(loc.as_str(), "path" | "query" | "header" | "cookie") {
                    bail!("invalid parameter location {:?}", p.r#in);
                }
                let mut schema = p.schema.clone().unwrap_or_else(|| json!({}));
                if let Some(t) = &p.r#type {
                    schema["type"] = json!(t);
                }
                if let Some(f) = &p.format {
                    schema["format"] = json!(f);
                }
                let mut pval = json!({
                    "name": p.name.trim(),
                    "in": loc,
                    "required": loc == "path" || p.required,
                    "schema": schema,
                });
                if let Some(flag) = p.object_id {
                    pval["x-wafi-object-id"] = json!(flag);
                }
                if p.pagination {
                    pval["x-wafi-pagination"] = json!(true);
                }
                if let Some(bind) = &p.bind {
                    pval["x-wafi-bind"] = json!(bind);
                }
                if !p.bind_bypass_scopes.is_empty() {
                    pval["x-wafi-bind-bypass-scopes"] = json!(p.bind_bypass_scopes);
                }
                params.push(pval);
            }
            op["parameters"] = Value::Array(params);
        }
        if self.request_body_schema.is_some() || !self.content_types.is_empty() {
            let cts = if self.content_types.is_empty() {
                vec!["application/json".to_string()]
            } else {
                self.content_types.clone()
            };
            let mut content = wafi_common::json::Map::new();
            for ct in cts {
                let s = if ct.eq_ignore_ascii_case("application/json") || ct.ends_with("+json") {
                    self.request_body_schema
                        .clone()
                        .unwrap_or_else(|| json!({}))
                } else {
                    json!({})
                };
                content.insert(ct.to_ascii_lowercase(), json!({"schema": s}));
            }
            op["requestBody"] = json!({
                "required": self.request_body_required,
                "content": content,
            });
        }
        if !self.response_statuses.is_empty() {
            let mut resps = wafi_common::json::Map::new();
            for code in &self.response_statuses {
                resps.insert(code.clone(), json!({"description": "declared"}));
            }
            op["responses"] = Value::Object(resps);
        } else if op.get("responses").is_none() {
            op["responses"] = json!({"200": {"description": "ok"}});
        }
        if !self.requires.is_empty() {
            op["x-wafi-requires"] = json!(self.requires);
        }
        if let Some(b) = &self.bola {
            let mut bobj = wafi_common::json::Map::new();
            if let Some(v) = b.distinct_ids {
                bobj.insert("distinct_ids".into(), json!(v));
            }
            if let Some(v) = b.sequential_hits {
                bobj.insert("sequential_hits".into(), json!(v));
            }
            if let Some(v) = b.probe_min_distinct {
                bobj.insert("probe_min_distinct".into(), json!(v));
            }
            if let Some(v) = b.denied_ratio {
                bobj.insert("denied_ratio".into(), json!(v));
            }
            if let Some(v) = b.points {
                bobj.insert("points".into(), json!(v));
            }
            if let Some(v) = b.mode {
                bobj.insert("mode".into(), json!(v.as_str()));
            }
            op["x-wafi-bola"] = Value::Object(bobj);
        }
        Ok((method, path, op))
    }
}

impl ApiConfig {
    /// Effective action for a given [`DeviationKind`], honoring explicit
    /// `[sites.<name>.api.policy]` overrides before falling back to site defaults.
    pub fn action_for(&self, kind: DeviationKind) -> Mode {
        if let Some(&override_act) = self.policy.get(&kind) {
            return override_act;
        }
        match kind {
            // Advisory/statistical deviations default to detect unless explicitly overridden.
            DeviationKind::DeprecatedOrZombie
            | DeviationKind::WriteOnlyDataExposure
            | DeviationKind::SequenceViolation
            | DeviationKind::AuthPostureRegression => Mode::Detect,
            DeviationKind::BolaAnomaly => self.bola.as_ref().map_or(Mode::Off, |b| b.mode),
            _ => self.mode,
        }
    }
}

fn default_max() -> usize {
    1000
}
fn default_zombie_after_secs() -> u64 {
    30 * 86_400
}
fn default_one() -> u64 {
    1
}
fn default_true() -> bool {
    true
}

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
#[derive(Clone, Debug)]
struct ParamLearner {
    calls: u64,
    all_int: bool,
    all_bool: bool,
    all_uuid: bool,
    min_int: Option<i64>,
    max_int: Option<i64>,
    values: MiniHll,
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

#[derive(Default)]
struct Endpoint {
    calls: u64,
    /// By status class: 1xx..5xx.
    statuses: [u64; 5],
    /// Exact status code counts (capped at 16 distinct codes for drift checks).
    exact_statuses: BTreeMap<u16, u64>,
    params: BTreeSet<String>,
    param_stats: BTreeMap<String, ParamLearner>,
    headers: BTreeSet<String>,
    content_types: BTreeSet<String>,
    /// Distinct client sources (64-byte bounded HLL).
    sources: MiniHll,
    /// Bounded top-5 client source IPs for Admin API visibility.
    top_sources: Vec<(IpAddr, u64)>,
    /// Auth Posture tracking: calls with verified principal/auth vs unauth 2xx.
    auth_calls: u64,
    unauth_2xx_calls: u64,
    /// Sensitive-data hits observed in JSON responses: `(json_path, kind) -> count`
    /// (Issue #82, capped at 64 entries per endpoint).
    sensitive_fields: BTreeMap<(String, String), u64>,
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

/// What clients called (`ContractLearner` + Discovery Inventory).
pub struct Inventory {
    endpoints: ShardedMap<(String, String), Endpoint>,
    /// Calls not recorded (the inventory was full).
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
            if is_notable_api_header(&h) {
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
            if !ct.is_empty() {
                entry.content_types.insert(ct);
            }
        }
        if let Some(ip) = client_ip {
            entry.record_source(ip);
        }
        auth_regression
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
            let fkey = (h.path.clone(), h.kind.clone());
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
                let has_drift = !undeclared_query.is_empty()
                    || !undeclared_headers.is_empty()
                    || !undeclared_cts.is_empty()
                    || !undeclared_statuses.is_empty();
                if has_drift {
                    drift = json!({
                        "undeclared_query_params": undeclared_query,
                        "undeclared_headers": undeclared_headers,
                        "undeclared_content_types": undeclared_cts,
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
                "distinct_sources": distinct_sources,
                "top_sources": top_sources_json,
                "first_seen": v.first,
                "last_seen": v.last,
                "drift": drift,
                "zombie_reason": zombie_reason,
                "risk": risk_level,
                "risk_score": risk_score,
                "risk_reasons": risk_reasons,
                "sensitive_data": sensitive_json,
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

/// Where a contract parameter lives in an HTTP request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamLocation {
    Path,
    Query,
    Header,
    Cookie,
}

/// Identity-to-object claim binding (`x-wafi-bind` on an OpenAPI parameter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimBinding {
    /// `"principal.id"` / `"principal.sub"` or `"claim:<name>"`.
    pub source: String,
    /// Scopes/roles allowed to access objects owned by other principals.
    pub bypass_scopes: Vec<String>,
}

/// Expected scalar type for coercing URL/header parameter strings before
/// validating against `wafi_common::json_schema::Validator`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScalarType {
    String,
    Integer,
    Number,
    Boolean,
    Any,
}

/// OpenAPI 3.0 parameter serialization styles for `type: array` (#141).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArrayStyle {
    Form,
    SpaceDelimited,
    PipeDelimited,
    Simple,
}

/// Compiled OpenAPI array parameter metadata (`style`, `explode`, item type).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ArrayMeta {
    style: ArrayStyle,
    explode: bool,
    item_scalar: ScalarType,
    item_is_uuid: bool,
}

fn coerce_scalar(raw: &str, scalar: ScalarType) -> Value {
    match scalar {
        ScalarType::Integer => {
            if let Ok(n) = raw.parse::<i64>() {
                json!(n)
            } else if let Ok(n) = raw.parse::<u64>() {
                json!(n)
            } else {
                Value::String(raw.to_string())
            }
        }
        ScalarType::Number => {
            if let Ok(n) = raw.parse::<f64>()
                && n.is_finite()
            {
                json!(n)
            } else {
                Value::String(raw.to_string())
            }
        }
        ScalarType::Boolean => match raw {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => Value::String(raw.to_string()),
        },
        ScalarType::String | ScalarType::Any => Value::String(raw.to_string()),
    }
}

/// Compiled OpenAPI parameter contract (`path`, `query`, `header`, `cookie`).
pub struct ParamSpec {
    pub name: String,
    pub location: ParamLocation,
    pub required: bool,
    scalar: ScalarType,
    is_uuid_format: bool,
    array: Option<ArrayMeta>,
    validator: Option<crate::json_schema::Validator>,
    pub object_slot: bool,
    pub pagination: bool,
    pub claim_bind: Option<ClaimBinding>,
}

impl ParamSpec {
    /// Whether repeated query occurrences (`?tag=a&tag=b`) are valid OpenAPI
    /// exploded array syntax rather than HPP parameter pollution.
    fn allows_repeated_query(&self) -> bool {
        self.array
            .is_some_and(|a| a.explode && a.style == ArrayStyle::Form)
    }

    /// Coerce one or more wire values (`raws`) according to the parameter's
    /// OpenAPI `schema`, `style`, and `explode`, and validate all JSON Schema
    /// constraints (`type`, `format: uuid`, `enum`, `minimum`/`maximum`,
    /// `minItems`/`maxItems`, `uniqueItems`, `pattern`).
    fn validate_values(&self, raws: &[&str]) -> Result<(), String> {
        let Some(meta) = self.array else {
            for &raw in raws {
                self.validate_value(raw)?;
            }
            return Ok(());
        };
        let mut items_str: Vec<&str> = Vec::new();
        if meta.explode && meta.style == ArrayStyle::Form {
            for &raw in raws {
                items_str.push(raw);
            }
        } else {
            let delim = match meta.style {
                ArrayStyle::SpaceDelimited => ' ',
                ArrayStyle::PipeDelimited => '|',
                ArrayStyle::Form | ArrayStyle::Simple => ',',
            };
            for &raw in raws {
                if raw.is_empty() {
                    continue;
                }
                for part in raw.split(delim) {
                    items_str.push(part);
                }
            }
        }
        if meta.item_is_uuid {
            for item in &items_str {
                if !is_uuid(item) {
                    return Err(format!(
                        "{} array parameter {:?} contains invalid UUID {:?}",
                        location_label(self.location),
                        self.name,
                        item
                    ));
                }
            }
        }
        let Some(validator) = &self.validator else {
            return Ok(());
        };
        let coerced: Vec<Value> = items_str
            .into_iter()
            .map(|s| coerce_scalar(s, meta.item_scalar))
            .collect();
        let instance = Value::Array(coerced);
        let json_bytes = wafi_common::json::to_vec(&instance).unwrap_or_default();
        let errors = match validator.errors_json(&json_bytes, 2) {
            Ok(e) => e,
            Err(e) => {
                return Err(format!(
                    "{} parameter {:?}: {e}",
                    location_label(self.location),
                    self.name
                ));
            }
        };
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{} parameter {:?}: {}",
                location_label(self.location),
                self.name,
                errors[0]
            ))
        }
    }

    /// Coerce a single wire string to a typed JSON scalar matching the
    /// parameter's OpenAPI schema and validate all constraints.
    fn validate_value(&self, raw: &str) -> Result<(), String> {
        if self.is_uuid_format && !is_uuid(raw) {
            return Err(format!(
                "{} parameter {:?} must be a valid UUID",
                location_label(self.location),
                self.name
            ));
        }
        let Some(validator) = &self.validator else {
            return Ok(());
        };
        let instance = coerce_scalar(raw, self.scalar);
        let json_bytes = wafi_common::json::to_vec(&instance).unwrap_or_default();
        let errors = match validator.errors_json(&json_bytes, 2) {
            Ok(e) => e,
            Err(e) => {
                return Err(format!(
                    "{} parameter {:?}: {e}",
                    location_label(self.location),
                    self.name
                ));
            }
        };
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{} parameter {:?}: {}",
                location_label(self.location),
                self.name,
                errors[0]
            ))
        }
    }
}

fn location_label(loc: ParamLocation) -> &'static str {
    match loc {
        ParamLocation::Path => "path",
        ParamLocation::Query => "query",
        ParamLocation::Header => "header",
        ParamLocation::Cookie => "cookie",
    }
}

/// Contract-derived object identifier slot for BOLA and Object Provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSlot {
    pub name: String,
    pub location: ParamLocation,
    /// 0-based path segment index when `location == ParamLocation::Path`.
    pub path_index: Option<usize>,
    pub claim_bind: Option<ClaimBinding>,
}

/// One OpenAPI security requirement entry (a single OR branch; all schemes
/// inside it must be satisfied with their required scopes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityRequirement {
    pub schemes: Vec<(String, Vec<String>)>,
}

/// Compiled authentication & BFLA scope contract for an operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthContract {
    Public,
    Required(Vec<SecurityRequirement>),
}

/// Security scheme descriptor compiled from `components.securitySchemes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecuritySchemeKind {
    HttpBearer,
    HttpBasic,
    ApiKeyHeader(String),
    ApiKeyQuery(String),
    ApiKeyCookie(String),
    OAuth2OrOidc,
    MutualTls,
    Unknown,
}

/// One compiled operation (`EndpointContract`) of the site's `ApiContract`.
pub struct Operation {
    pub id: u16,
    pub method: String,
    pub template: String,
    pub deprecated: bool,
    pub auth: AuthContract,
    pub path_params: Vec<ParamSpec>,
    pub query_params: Vec<ParamSpec>,
    pub header_params: Vec<ParamSpec>,
    pub cookie_params: Vec<ParamSpec>,
    pub object_slots: Vec<ObjectSlot>,
    pub body: Option<crate::json_schema::Validator>,
    pub body_required: bool,
    pub body_content_types: BTreeSet<String>,
    /// JSON property paths marked `readOnly: true` in the request body schema
    /// (client writes trigger BOPLA Mass Assignment).
    pub read_only_paths: Vec<Vec<String>>,
    /// Declared OpenAPI response status codes (`"200"`, `"2XX"`, `"DEFAULT"`).
    pub response_statuses: BTreeSet<String>,
    pub response_content_types: BTreeSet<String>,
    /// JSON property paths marked `writeOnly: true` in response schemas
    /// (backend emission triggers BOPLA Excessive Data Exposure).
    pub write_only_paths: Vec<Vec<String>>,
    /// Field names eligible for Object Provenance Bloom extraction from JSON
    /// responses.
    pub response_id_fields: Vec<String>,
    /// Prerequisite operation IDs (`x-wafi-requires`) that must appear earlier
    /// in the session's sequence history.
    pub requires_ops: Vec<u16>,
    /// Optional per-endpoint BOLA threshold override (`x-wafi-bola`).
    pub bola_override: Option<BolaEndpointRule>,
}

impl std::fmt::Debug for Operation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.method, self.template)
    }
}

/// Why a request is not in the description (legacy simple struct kept for
/// caller compatibility).
#[derive(Debug, PartialEq, Eq)]
pub struct Violation {
    pub status: u16,
    pub reason: String,
}

/// Request context passed to [`Spec::check_request`].
pub struct ContractRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(String, String)],
    pub principal_id: Option<&'a str>,
    pub principal_scopes: &'a [String],
    pub principal_auth: Option<crate::ext::VerifiedAuthMethod>,
    pub claims: &'a BTreeMap<String, String>,
    pub require_verified_principal: bool,
}

/// Result of matching and validating request headers/params against [`Spec`].
#[derive(Debug)]
pub struct MatchedOperation {
    pub operation: Arc<Operation>,
    /// Extracted `(param_name, value)` pairs from the URL path.
    pub path_values: Vec<(String, String)>,
    /// Parsed `(param_name, value)` pairs from the query string.
    pub query_values: Vec<(String, String)>,
    /// Non-fatal advisory deviations (e.g. `DeprecatedOrZombie` on a
    /// `deprecated: true` endpoint).
    pub advisories: Vec<ContractDeviation>,
}

/// Full result of [`Spec::evaluate_request`]: carries BOTH the matched
/// operation (whenever routing succeeded) AND all deviations collected across
/// auth, parameter-location conflicts, claim bindings, typed params, and
/// deprecation, so `detect`-mode deviations can never short-circuit downstream
/// body, sequence, or BOLA enforcement.
#[derive(Debug)]
pub struct CheckOutcome {
    pub matched: Option<MatchedOperation>,
    pub deviations: Vec<ContractDeviation>,
}

/// O(path depth) literal-first segment trie for zero-regex OpenAPI routing.
#[derive(Default)]
struct TrieNode {
    literals: BTreeMap<String, usize>,
    /// `literals` by their ASCII lowercase (literals differing only in case
    /// share an entry).
    folded: BTreeMap<String, Vec<usize>>,
    param_child: Option<usize>,
    /// Operations anchored at this path node (ordered by method).
    operations: Vec<Arc<Operation>>,
}

struct PathTrie {
    nodes: Vec<TrieNode>,
}

impl PathTrie {
    fn new() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
        }
    }

    fn insert(&mut self, full_template: &str, op: Arc<Operation>) {
        let mut cur = 0usize;
        let trimmed = full_template.trim_end_matches('/');
        if !trimmed.is_empty() && trimmed != "/" {
            for seg in trimmed.split('/').skip(1) {
                let is_param = seg.starts_with('{') && seg.ends_with('}') && seg.len() > 2;
                cur = if is_param {
                    if let Some(child) = self.nodes[cur].param_child {
                        child
                    } else {
                        let next = self.nodes.len();
                        self.nodes.push(TrieNode::default());
                        self.nodes[cur].param_child = Some(next);
                        next
                    }
                } else if let Some(&child) = self.nodes[cur].literals.get(seg) {
                    child
                } else {
                    let next = self.nodes.len();
                    self.nodes.push(TrieNode::default());
                    self.nodes[cur].literals.insert(seg.to_string(), next);
                    self.nodes[cur]
                        .folded
                        .entry(seg.to_ascii_lowercase())
                        .or_default()
                        .push(next);
                    next
                };
            }
        }
        self.nodes[cur].operations.push(op);
    }

    /// Iterative literal-first lookup (bounded stack depth, zero recursion).
    /// Returns the matching operations at the most specific matching node plus
    /// the raw values captured by `{param}` segments along that path. A path
    /// matching no template exactly is looked up again with literal segments
    /// compared without regard to ASCII case: many applications route
    /// `/API/Orders` to the handler of `/api/orders`, and the contract (its
    /// request body, say) must not be sidestepped that way.
    fn lookup<'a>(&self, path: &'a str) -> Option<(&[Arc<Operation>], Vec<&'a str>)> {
        self.lookup_with(path, false)
            .or_else(|| self.lookup_with(path, true))
    }

    fn lookup_with<'a>(
        &self,
        path: &'a str,
        fold: bool,
    ) -> Option<(&[Arc<Operation>], Vec<&'a str>)> {
        let trimmed = path.trim_end_matches('/');
        let segs: Vec<&'a str> = if trimmed.is_empty() || trimmed == "/" {
            Vec::new()
        } else {
            trimmed.split('/').skip(1).collect()
        };
        if segs.len() > 64 {
            return None;
        }
        // Explicit stack: `(node_idx, seg_idx, captured_param_values)`.
        // Push `param_child` first and `literal` second so `pop()` always
        // explores literal segments BEFORE parameter segments.
        let mut stack: Vec<(usize, usize, Vec<&'a str>)> = Vec::with_capacity(8);
        stack.push((0, 0, Vec::new()));
        while let Some((node_idx, depth, captured)) = stack.pop() {
            let node = &self.nodes[node_idx];
            if depth == segs.len() {
                if !node.operations.is_empty() {
                    return Some((&node.operations, captured));
                }
                continue;
            }
            let seg = segs[depth];
            if let Some(pchild) = node.param_child {
                let mut next_cap = captured.clone();
                next_cap.push(seg);
                stack.push((pchild, depth + 1, next_cap));
            }
            if fold {
                for &lchild in node
                    .folded
                    .get(&seg.to_ascii_lowercase())
                    .into_iter()
                    .flatten()
                {
                    stack.push((lchild, depth + 1, captured.clone()));
                }
            } else if let Some(&lchild) = node.literals.get(seg) {
                stack.push((lchild, depth + 1, captured));
            }
        }
        None
    }
}

/// The site's compiled `ApiContract`.
pub struct Spec {
    trie: PathTrie,
    operations: Vec<Arc<Operation>>,
    security_schemes: BTreeMap<String, SecuritySchemeKind>,
}

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// A local `$ref` (`#/components/...`) resolved.
fn resolve<'a>(doc: &'a Value, value: &'a Value) -> &'a Value {
    resolve_at(doc, value, String::new()).0
}

fn resolve_at<'a>(doc: &'a Value, value: &'a Value, pointer: String) -> (&'a Value, String) {
    let (mut value, mut pointer) = (value, pointer);
    for _ in 0..8 {
        match value.get("$ref").and_then(Value::as_str) {
            Some(r) if r.starts_with("#/") => match doc.pointer(&r[1..]) {
                Some(target) => (value, pointer) = (target, r[1..].to_string()),
                None => break,
            },
            _ => break,
        }
    }
    (value, pointer)
}

fn token(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// Recursively extract property paths with `flag_key: true` (`"readOnly"` or
/// `"writeOnly"`) from an OpenAPI schema (depth capped at 12, count capped at 64).
fn collect_flagged_paths(
    doc: &Value,
    schema: &Value,
    flag_key: &str,
    prefix: &mut Vec<String>,
    out: &mut Vec<Vec<String>>,
    depth: usize,
) {
    if depth >= 12 || out.len() >= 64 {
        return;
    }
    let resolved = resolve(doc, schema);
    for combiner in ["allOf", "oneOf", "anyOf"] {
        if let Some(subs) = resolved.get(combiner).and_then(Value::as_array) {
            for sub in subs {
                collect_flagged_paths(doc, sub, flag_key, prefix, out, depth + 1);
            }
        }
    }
    if let Some(props) = resolved.get("properties").and_then(Value::as_object) {
        for (prop_name, prop_schema) in props {
            if out.len() >= 64 {
                return;
            }
            let prop_res = resolve(doc, prop_schema);
            prefix.push(prop_name.clone());
            if prop_res[flag_key].as_bool() == Some(true) {
                out.push(prefix.clone());
            } else {
                collect_flagged_paths(doc, prop_res, flag_key, prefix, out, depth + 1);
            }
            prefix.pop();
        }
    }
    if let Some(items) = resolved.get("items") {
        prefix.push("*".to_string());
        collect_flagged_paths(doc, items, flag_key, prefix, out, depth + 1);
        prefix.pop();
    }
}

#[derive(Default)]
struct RawBodyContractFindings {
    conflict_detail: Option<String>,
    flagged_field: Option<String>,
    parse_error: bool,
    truncated: bool,
}

/// Stream-scan raw JSON tokens without collapsing duplicate object keys
/// so neither case-variant keys (`{"ID":"alice","id":"victim"}`), shadowed
/// duplicates (`{"id":"victim","id":"alice"}`, `{"user":{"role":"admin"},"user":{}}`),
/// nor lone UTF-16 surrogates can bypass `ParamLocationConflict`, `readOnly`
/// mass-assignment, or `writeOnly` BOPLA checks.
fn scan_raw_json_body_contract(
    body: &[u8],
    url_params: &[(&str, &str)],
    flagged_paths: &[Vec<String>],
) -> RawBodyContractFindings {
    use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    const MAX_DEPTH: usize = 64;
    let mut out = RawBodyContractFindings::default();
    let trimmed = body.trim_ascii();
    if trimmed.is_empty() || (url_params.is_empty() && flagged_paths.is_empty()) {
        return out;
    }

    struct Ctx<'a> {
        url_params: &'a [(&'a str, &'a str)],
        url_match_counts: Vec<usize>,
        flagged_paths: &'a [Vec<String>],
        path: Vec<String>,
        out: &'a mut RawBodyContractFindings,
    }

    impl Ctx<'_> {
        fn check_top_level_scalar(&mut self, key: &str, scalar: Option<&str>) {
            if self.out.conflict_detail.is_some() {
                return;
            }
            for (idx, &(pname, pval)) in self.url_params.iter().enumerate() {
                if key.eq_ignore_ascii_case(pname) {
                    self.url_match_counts[idx] += 1;
                    if self.url_match_counts[idx] > 1 {
                        self.out.conflict_detail = Some(format!(
                            "BOLA parameter pollution: duplicate/case-variant body field {pname:?} conflicts with URL parameter"
                        ));
                        return;
                    }
                    if let Some(bs) = scalar
                        && bs != pval
                    {
                        self.out.conflict_detail = Some(format!(
                            "BOLA parameter pollution: body field {pname:?} conflicts with URL parameter"
                        ));
                        return;
                    }
                }
            }
        }

        fn check_flagged_path(&mut self) {
            if self.out.flagged_field.is_some() || self.flagged_paths.is_empty() {
                return;
            }
            for ro in self.flagged_paths {
                if ro.len() == self.path.len()
                    && ro.iter().zip(self.path.iter()).all(|(a, b)| a == b)
                {
                    self.out.flagged_field = Some(ro.join("."));
                    return;
                }
            }
        }
    }

    struct Seed<'a, 'b> {
        ctx: &'a mut Ctx<'b>,
        depth: usize,
        top_key: Option<&'a str>,
    }

    impl<'de> DeserializeSeed<'de> for Seed<'_, '_> {
        type Value = ();

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Seed<'_, '_> {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any JSON value")
        }

        fn visit_bool<E>(self, _v: bool) -> Result<(), E> {
            if let Some(k) = self.top_key {
                self.ctx.check_top_level_scalar(k, None);
            }
            Ok(())
        }

        fn visit_unit<E>(self) -> Result<(), E> {
            if let Some(k) = self.top_key {
                self.ctx.check_top_level_scalar(k, None);
            }
            Ok(())
        }

        fn visit_i64<E>(self, v: i64) -> Result<(), E> {
            if let Some(k) = self.top_key {
                let s = v.to_string();
                self.ctx.check_top_level_scalar(k, Some(&s));
            }
            Ok(())
        }

        fn visit_u64<E>(self, v: u64) -> Result<(), E> {
            if let Some(k) = self.top_key {
                let s = v.to_string();
                self.ctx.check_top_level_scalar(k, Some(&s));
            }
            Ok(())
        }

        fn visit_f64<E>(self, v: f64) -> Result<(), E> {
            if let Some(k) = self.top_key {
                let s = v.to_string();
                self.ctx.check_top_level_scalar(k, Some(&s));
            }
            Ok(())
        }

        fn visit_str<E>(self, v: &str) -> Result<(), E> {
            if let Some(k) = self.top_key {
                self.ctx.check_top_level_scalar(k, Some(v));
            }
            Ok(())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            if let Some(k) = self.top_key {
                self.ctx.check_top_level_scalar(k, None);
            }
            if self.depth >= MAX_DEPTH {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    self.ctx.out.truncated = true;
                }
                return Ok(());
            }
            self.ctx.path.push("*".to_string());
            while seq
                .next_element_seed(Seed {
                    ctx: self.ctx,
                    depth: self.depth + 1,
                    top_key: None,
                })?
                .is_some()
            {}
            self.ctx.path.pop();
            Ok(())
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            if let Some(k) = self.top_key {
                self.ctx.check_top_level_scalar(k, None);
            }
            if self.depth >= MAX_DEPTH {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {
                    self.ctx.out.truncated = true;
                }
                return Ok(());
            }
            let is_root = self.depth == 0;
            while let Some(k) = map.next_key::<String>()? {
                self.ctx.path.push(k.clone());
                self.ctx.check_flagged_path();
                map.next_value_seed(Seed {
                    ctx: self.ctx,
                    depth: self.depth + 1,
                    top_key: if is_root { Some(k.as_str()) } else { None },
                })?;
                self.ctx.path.pop();
            }
            Ok(())
        }
    }

    let run_once = |slice: &[u8], out: &mut RawBodyContractFindings| -> bool {
        *out = RawBodyContractFindings::default();
        let mut ctx = Ctx {
            url_params,
            url_match_counts: vec![0; url_params.len()],
            flagged_paths,
            path: Vec::new(),
            out,
        };
        wafi_common::json::from_slice_seed(
            slice,
            Seed {
                ctx: &mut ctx,
                depth: 0,
                top_key: None,
            },
        )
        .is_ok()
    };

    if !run_once(trimmed, &mut out) {
        if let Some(sanitized) = crate::api::sensitive::replace_lone_surrogate_escapes(trimmed) {
            if !run_once(&sanitized, &mut out) {
                out.parse_error = true;
            }
        } else {
            out.parse_error = true;
        }
    }
    out
}

fn parse_security_requirements(val: &Value) -> Option<AuthContract> {
    let arr = val.as_array()?;
    if arr.is_empty() {
        return Some(AuthContract::Public);
    }
    let mut reqs = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if obj.is_empty() {
            // OpenAPI `{}` inside `security` explicitly allows anonymous access.
            return Some(AuthContract::Public);
        }
        let mut schemes = Vec::new();
        for (scheme_name, scopes_val) in obj {
            let scopes: Vec<String> = scopes_val
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            schemes.push((scheme_name.clone(), scopes));
        }
        reqs.push(SecurityRequirement { schemes });
    }
    if reqs.is_empty() {
        Some(AuthContract::Public)
    } else {
        Some(AuthContract::Required(reqs))
    }
}

fn parse_security_schemes(doc: &Value) -> BTreeMap<String, SecuritySchemeKind> {
    let mut out = BTreeMap::new();
    let Some(map) = doc["components"]["securitySchemes"].as_object() else {
        return out;
    };
    for (name, raw) in map {
        let s = resolve(doc, raw);
        let kind = match s["type"].as_str().unwrap_or("") {
            "http" => {
                if s["scheme"]
                    .as_str()
                    .is_some_and(|m| m.eq_ignore_ascii_case("basic"))
                {
                    SecuritySchemeKind::HttpBasic
                } else {
                    SecuritySchemeKind::HttpBearer
                }
            }
            "apiKey" => {
                let key_name = s["name"].as_str().unwrap_or("x-api-key").to_string();
                match s["in"].as_str().unwrap_or("header") {
                    "query" => SecuritySchemeKind::ApiKeyQuery(key_name),
                    "cookie" => SecuritySchemeKind::ApiKeyCookie(key_name),
                    _ => SecuritySchemeKind::ApiKeyHeader(key_name),
                }
            }
            "oauth2" | "openIdConnect" => SecuritySchemeKind::OAuth2OrOidc,
            "mutualTLS" => SecuritySchemeKind::MutualTls,
            _ => SecuritySchemeKind::Unknown,
        };
        out.insert(name.clone(), kind);
    }
    out
}

fn parse_scalar_type(schema: &Value) -> ScalarType {
    match schema["type"].as_str() {
        Some("integer") => ScalarType::Integer,
        Some("number") => ScalarType::Number,
        Some("boolean") => ScalarType::Boolean,
        Some("string") => ScalarType::String,
        _ => ScalarType::Any,
    }
}

fn parse_claim_binding(param: &Value, schema: &Value) -> Option<ClaimBinding> {
    let source = param["x-wafi-bind"]
        .as_str()
        .or_else(|| schema["x-wafi-bind"].as_str())?
        .trim()
        .to_string();
    if source.is_empty() {
        return None;
    }
    let bypass_scopes: Vec<String> = param["x-wafi-bind-bypass-scopes"]
        .as_array()
        .or_else(|| schema["x-wafi-bind-bypass-scopes"].as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    Some(ClaimBinding {
        source,
        bypass_scopes,
    })
}

fn parse_bola_override(op: &Value, method: &str, full_template: &str) -> Option<BolaEndpointRule> {
    let obj = op.get("x-wafi-bola")?.as_object()?;
    let mode = obj.get("mode").and_then(Value::as_str).and_then(|s| {
        [Mode::Off, Mode::Detect, Mode::Block]
            .into_iter()
            .find(|m| s.eq_ignore_ascii_case(m.as_str()))
    });
    Some(BolaEndpointRule {
        path: full_template.to_string(),
        method: vec![method.to_ascii_uppercase()],
        distinct_ids: obj.get("distinct_ids").and_then(Value::as_u64),
        sequential_hits: obj.get("sequential_hits").and_then(Value::as_u64),
        probe_min_distinct: obj.get("probe_min_distinct").and_then(Value::as_u64),
        denied_ratio: obj.get("denied_ratio").and_then(Value::as_f64),
        points: obj.get("points").and_then(Value::as_f64),
        mode,
    })
}

impl Spec {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let doc: Value = if text.trim_start().starts_with('{') {
            wafi_common::json::from_str(&text)?
        } else {
            wafi_common::yaml::to_json(&text)?
        };
        Self::compile(&doc).with_context(|| format!("OpenAPI description {}", path.display()))
    }

    pub fn compile(doc: &Value) -> anyhow::Result<Self> {
        let version = doc["openapi"].as_str().unwrap_or("");
        if !version.starts_with("3.") {
            bail!("an OpenAPI 3 description is needed (openapi: 3.x)");
        }
        let base = doc["servers"][0]["url"]
            .as_str()
            .map(|url| {
                let path = match url.find("://") {
                    Some(i) => url[i + 3..].find('/').map_or("", |j| &url[i + 3 + j..]),
                    None => url,
                };
                path.trim_end_matches('/').to_string()
            })
            .unwrap_or_default();
        let Some(paths) = doc["paths"].as_object() else {
            bail!("no paths");
        };

        let root_auth =
            parse_security_requirements(&doc["security"]).unwrap_or(AuthContract::Public);
        let security_schemes = parse_security_schemes(doc);
        let mut schemas = crate::json_schema::Document::new(doc)?;

        struct PendingOp {
            op: Operation,
            body_root: Option<crate::json_schema::Root>,
            param_roots: Vec<(ParamLocation, usize, crate::json_schema::Root)>,
            requires_names: Vec<String>,
        }
        let mut pending: Vec<PendingOp> = Vec::new();
        let mut next_id: u16 = 0;

        for (template, item) in paths {
            if !template.starts_with('/') {
                bail!("path {template:?} must start with /");
            }
            let (item, item_at) = resolve_at(doc, item, format!("/paths/{}", token(template)));
            let full = format!("{base}{template}");

            // Record `{param}` segment indices from the full path template.
            let mut path_param_positions: BTreeMap<String, usize> = BTreeMap::new();
            let mut ordered_path_names: Vec<(String, usize)> = Vec::new();
            for (idx, seg) in full.trim_end_matches('/').split('/').skip(1).enumerate() {
                if let Some(pname) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                    && !pname.is_empty()
                {
                    path_param_positions.insert(pname.to_string(), idx);
                    ordered_path_names.push((pname.to_string(), idx));
                }
            }

            let shared_params: Vec<(&Value, String)> = item["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
                .map(|(idx, p)| resolve_at(doc, p, format!("{item_at}/parameters/{idx}")))
                .collect();

            for method in METHODS {
                let Some(op_val) = item.get(method) else {
                    continue;
                };
                let op_at = format!("{item_at}/{method}");
                let auth = parse_security_requirements(&op_val["security"])
                    .unwrap_or_else(|| root_auth.clone());
                let deprecated = op_val["deprecated"].as_bool().unwrap_or(false);

                let op_params = op_val["parameters"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .enumerate()
                    .map(|(idx, p)| resolve_at(doc, p, format!("{op_at}/parameters/{idx}")));

                let mut path_params: Vec<ParamSpec> = Vec::new();
                let mut query_params: Vec<ParamSpec> = Vec::new();
                let mut header_params: Vec<ParamSpec> = Vec::new();
                let mut cookie_params: Vec<ParamSpec> = Vec::new();
                let mut param_roots: Vec<(ParamLocation, usize, crate::json_schema::Root)> =
                    Vec::new();

                for (p, p_at) in shared_params.iter().cloned().chain(op_params) {
                    let Some(raw_name) = p["name"].as_str() else {
                        continue;
                    };
                    let loc = match p["in"].as_str() {
                        Some("path") => ParamLocation::Path,
                        Some("query") => ParamLocation::Query,
                        Some("header") => ParamLocation::Header,
                        Some("cookie") => ParamLocation::Cookie,
                        _ => continue,
                    };
                    let name = if loc == ParamLocation::Header {
                        raw_name.to_ascii_lowercase()
                    } else {
                        raw_name.to_string()
                    };
                    let (schema_val, schema_at) = if p.get("schema").is_some_and(|v| !v.is_null()) {
                        let (sv, sat) = resolve_at(doc, &p["schema"], format!("{p_at}/schema"));
                        (Some(sv), Some(sat))
                    } else {
                        if p.get("content").is_some_and(|v| v.is_object()) {
                            tracing::warn!(
                                method,
                                path = %full,
                                param = %name,
                                "OpenAPI `content`-encoded parameter values are not validated by schema; see docs/gateway.md"
                            );
                        }
                        (None, None)
                    };
                    let raw_type = schema_val.and_then(|s| s["type"].as_str());
                    if raw_type == Some("object") {
                        tracing::warn!(
                            method,
                            path = %full,
                            param = %name,
                            "OpenAPI `type: object` parameter values are not validated by schema; see docs/gateway.md"
                        );
                    }
                    let array_meta = if raw_type == Some("array") {
                        let default_style = match loc {
                            ParamLocation::Query | ParamLocation::Cookie => ArrayStyle::Form,
                            ParamLocation::Path | ParamLocation::Header => ArrayStyle::Simple,
                        };
                        let style = match p["style"].as_str() {
                            Some("form") => ArrayStyle::Form,
                            Some("spaceDelimited") => ArrayStyle::SpaceDelimited,
                            Some("pipeDelimited") => ArrayStyle::PipeDelimited,
                            Some("simple") => ArrayStyle::Simple,
                            Some(other) => {
                                tracing::warn!(
                                    method,
                                    path = %full,
                                    param = %name,
                                    style = other,
                                    "unsupported OpenAPI array parameter style; falling back to default"
                                );
                                default_style
                            }
                            None => default_style,
                        };
                        let explode = p["explode"].as_bool().unwrap_or(style == ArrayStyle::Form);
                        let items_schema = schema_val
                            .and_then(|s| s.get("items"))
                            .map(|it| resolve(doc, it));
                        let item_scalar = items_schema.map_or(ScalarType::Any, parse_scalar_type);
                        let item_is_uuid = items_schema
                            .and_then(|s| s["format"].as_str())
                            .is_some_and(|f| f.eq_ignore_ascii_case("uuid"));
                        Some(ArrayMeta {
                            style,
                            explode,
                            item_scalar,
                            item_is_uuid,
                        })
                    } else {
                        None
                    };
                    let scalar = schema_val.map_or(ScalarType::Any, parse_scalar_type);
                    let is_uuid_format = schema_val
                        .and_then(|s| s["format"].as_str())
                        .is_some_and(|f| f.eq_ignore_ascii_case("uuid"));
                    let is_enum = schema_val
                        .and_then(|s| s["enum"].as_array())
                        .is_some_and(|a| !a.is_empty());
                    let pagination = p["x-wafi-pagination"].as_bool().unwrap_or(false)
                        || schema_val
                            .and_then(|s| s["x-wafi-pagination"].as_bool())
                            .unwrap_or(false);
                    let explicit_obj = p["x-wafi-object-id"]
                        .as_bool()
                        .or_else(|| schema_val.and_then(|s| s["x-wafi-object-id"].as_bool()));
                    let claim_bind = parse_claim_binding(p, schema_val.unwrap_or(&Value::Null));

                    // Contract-native ObjectSlot derivation:
                    // - explicit `x-wafi-object-id: true/false` always wins
                    // - `in: path` parameters are object slots unless marked pagination/enum/array
                    // - `in: query` parameters with `format: uuid` or `x-wafi-bind` are object slots
                    let object_slot = match explicit_obj {
                        Some(flag) => flag,
                        None if pagination
                            || is_enum
                            || scalar == ScalarType::Boolean
                            || array_meta.is_some() =>
                        {
                            false
                        }
                        None => {
                            loc == ParamLocation::Path || is_uuid_format || claim_bind.is_some()
                        }
                    };

                    let root = if let Some(sat) = schema_at
                        && raw_type != Some("object")
                    {
                        Some(schemas.add(&sat).map_err(|e| {
                            anyhow::anyhow!("{method} {template} param {name}: {e:#}")
                        })?)
                    } else {
                        None
                    };

                    let spec = ParamSpec {
                        name: name.clone(),
                        location: loc,
                        required: loc == ParamLocation::Path
                            || p["required"].as_bool().unwrap_or(false),
                        scalar,
                        is_uuid_format,
                        array: array_meta,
                        validator: None,
                        object_slot,
                        pagination,
                        claim_bind,
                    };

                    let list = match loc {
                        ParamLocation::Path => &mut path_params,
                        ParamLocation::Query => &mut query_params,
                        ParamLocation::Header => &mut header_params,
                        ParamLocation::Cookie => &mut cookie_params,
                    };
                    if let Some(pos) = list.iter().position(|x| x.name == name) {
                        list[pos] = spec;
                        param_roots.retain(|(l, i, _)| !(*l == loc && *i == pos));
                        if let Some(r) = root {
                            param_roots.push((loc, pos, r));
                        }
                    } else {
                        let idx = list.len();
                        list.push(spec);
                        if let Some(r) = root {
                            param_roots.push((loc, idx, r));
                        }
                    }
                }

                // Ensure every `{param}` in the path template has a Path ParamSpec
                // (even if omitted from `parameters:`), so ObjectSlot extraction works.
                for (pname, _) in &ordered_path_names {
                    if !path_params.iter().any(|p| p.name == *pname) {
                        path_params.push(ParamSpec {
                            name: pname.clone(),
                            location: ParamLocation::Path,
                            required: true,
                            scalar: ScalarType::Any,
                            is_uuid_format: false,
                            array: None,
                            validator: None,
                            object_slot: true,
                            pagination: false,
                            claim_bind: None,
                        });
                    }
                }

                // Collect contract-derived ObjectSlots in deterministic order.
                let mut object_slots: Vec<ObjectSlot> = Vec::new();
                for (pname, seg_idx) in &ordered_path_names {
                    if let Some(ps) = path_params.iter().find(|p| p.name == *pname)
                        && ps.object_slot
                    {
                        object_slots.push(ObjectSlot {
                            name: ps.name.clone(),
                            location: ParamLocation::Path,
                            path_index: Some(*seg_idx),
                            claim_bind: ps.claim_bind.clone(),
                        });
                    }
                }
                for ps in query_params
                    .iter()
                    .chain(header_params.iter())
                    .chain(cookie_params.iter())
                {
                    if ps.object_slot {
                        object_slots.push(ObjectSlot {
                            name: ps.name.clone(),
                            location: ps.location,
                            path_index: None,
                            claim_bind: ps.claim_bind.clone(),
                        });
                    }
                }

                // Request body contract (multi Content-Type + JSON / `*+json` Schema + readOnly BOPLA).
                let (body_val, body_at) =
                    resolve_at(doc, &op_val["requestBody"], format!("{op_at}/requestBody"));
                let mut body_content_types = BTreeSet::new();
                let mut json_media_key: Option<String> = None;
                if let Some(content_map) = body_val["content"].as_object() {
                    for ct in content_map.keys() {
                        let lower = ct.to_ascii_lowercase();
                        if lower == "application/json"
                            || (json_media_key.is_none() && lower.ends_with("+json"))
                        {
                            json_media_key = Some(ct.clone());
                        }
                        body_content_types.insert(lower);
                    }
                }
                let mut read_only_paths = Vec::new();
                let body_root = match json_media_key {
                    Some(ref media_key) if !body_val["content"][media_key]["schema"].is_null() => {
                        let at = format!("{body_at}/content/{}/schema", token(media_key));
                        let mut prefix = Vec::new();
                        collect_flagged_paths(
                            doc,
                            &body_val["content"][media_key]["schema"],
                            "readOnly",
                            &mut prefix,
                            &mut read_only_paths,
                            0,
                        );
                        Some(
                            schemas
                                .add(&at)
                                .map_err(|e| anyhow::anyhow!("{method} {template}: {e:#}"))?,
                        )
                    }
                    _ => None,
                };

                // Response contract (status codes, Content-Types, writeOnly BOPLA, Provenance fields).
                let mut response_statuses = BTreeSet::new();
                let mut response_content_types = BTreeSet::new();
                let mut write_only_paths = Vec::new();
                if let Some(resps) = op_val["responses"].as_object() {
                    for (code, raw_resp) in resps {
                        response_statuses.insert(code.to_ascii_uppercase());
                        let r = resolve(doc, raw_resp);
                        if let Some(cmap) = r["content"].as_object() {
                            for (ct, media) in cmap {
                                response_content_types.insert(ct.to_ascii_lowercase());
                                if !media["schema"].is_null() {
                                    let mut prefix = Vec::new();
                                    collect_flagged_paths(
                                        doc,
                                        &media["schema"],
                                        "writeOnly",
                                        &mut prefix,
                                        &mut write_only_paths,
                                        0,
                                    );
                                }
                            }
                        }
                    }
                }

                // Provenance ID fields: object slot names + `"id"` if any slot exists.
                let mut response_id_fields: Vec<String> =
                    object_slots.iter().map(|s| s.name.clone()).collect();
                if !response_id_fields.is_empty()
                    && !response_id_fields
                        .iter()
                        .any(|f| f.eq_ignore_ascii_case("id"))
                {
                    response_id_fields.push("id".to_string());
                }

                let requires_names: Vec<String> = op_val["x-wafi-requires"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                let bola_override = parse_bola_override(op_val, method, &full);

                if next_id == u16::MAX {
                    bail!("OpenAPI contract exceeds maximum {} operations", u16::MAX);
                }
                let op = Operation {
                    id: next_id,
                    method: method.to_ascii_uppercase(),
                    template: full.clone(),
                    deprecated,
                    auth,
                    path_params,
                    query_params,
                    header_params,
                    cookie_params,
                    object_slots,
                    body: None,
                    body_required: body_val["required"].as_bool().unwrap_or(false),
                    body_content_types,
                    read_only_paths,
                    response_statuses,
                    response_content_types,
                    write_only_paths,
                    response_id_fields,
                    requires_ops: Vec::new(),
                    bola_override,
                };
                next_id += 1;
                pending.push(PendingOp {
                    op,
                    body_root,
                    param_roots,
                    requires_names,
                });
            }
        }

        let validator_fn = schemas.finish();

        // Resolve `x-wafi-requires: ["POST /v1/cart", ...]` to operation IDs.
        let mut id_lookup: BTreeMap<(String, String), u16> = BTreeMap::new();
        for p in &pending {
            id_lookup.insert((p.op.method.clone(), p.op.template.clone()), p.op.id);
        }

        let mut trie = PathTrie::new();
        let mut operations: Vec<Arc<Operation>> = Vec::with_capacity(pending.len());
        for mut item in pending {
            item.op.body = item.body_root.map(&validator_fn);
            for (loc, idx, root) in item.param_roots {
                let target = match loc {
                    ParamLocation::Path => &mut item.op.path_params[idx],
                    ParamLocation::Query => &mut item.op.query_params[idx],
                    ParamLocation::Header => &mut item.op.header_params[idx],
                    ParamLocation::Cookie => &mut item.op.cookie_params[idx],
                };
                target.validator = Some(validator_fn(root));
            }
            for req_str in item.requires_names {
                if let Some((m, p)) = req_str.trim().split_once(' ') {
                    let key = (m.trim().to_ascii_uppercase(), p.trim().to_string());
                    if let Some(&req_id) = id_lookup.get(&key) {
                        item.op.requires_ops.push(req_id);
                    } else {
                        let key_base =
                            (m.trim().to_ascii_uppercase(), format!("{base}{}", p.trim()));
                        if let Some(&req_id) = id_lookup.get(&key_base) {
                            item.op.requires_ops.push(req_id);
                        }
                    }
                }
            }
            let arc = Arc::new(item.op);
            trie.insert(&arc.template, arc.clone());
            operations.push(arc);
        }

        Ok(Self {
            trie,
            operations,
            security_schemes,
        })
    }

    /// All compiled operations in this contract.
    pub fn operations(&self) -> &[Arc<Operation>] {
        &self.operations
    }

    /// Collect all OpenAPI `x-wafi-bola` overrides declared across operations.
    pub fn bola_overrides(&self) -> Vec<BolaEndpointRule> {
        self.operations
            .iter()
            .filter_map(|o| o.bola_override.clone())
            .collect()
    }

    /// Find the operation matching `(method, path)` without running validation.
    pub fn find_operation(&self, method: &str, path: &str) -> Option<Arc<Operation>> {
        let (ops, _) = self.trie.lookup(path)?;
        let method_up = method.to_ascii_uppercase();
        let eff = if method_up == "HEAD" && !ops.iter().any(|o| o.method == "HEAD") {
            "GET"
        } else {
            method_up.as_str()
        };
        ops.iter().find(|o| o.method == eff).cloned()
    }

    /// Match a discovered template (`/v1/orders/{id}`) against a contract
    /// operation (`/v1/orders/{orderId}`).
    pub fn match_discovered_template(
        &self,
        method: &str,
        discovered_template: &str,
    ) -> Option<&Arc<Operation>> {
        let method_up = method.to_ascii_uppercase();
        let d_segs: Vec<&str> = discovered_template
            .trim_end_matches('/')
            .split('/')
            .skip(1)
            .collect();
        self.operations.iter().find(|op| {
            if op.method != method_up {
                return false;
            }
            let o_segs: Vec<&str> = op
                .template
                .trim_end_matches('/')
                .split('/')
                .skip(1)
                .collect();
            if d_segs.len() != o_segs.len() {
                return false;
            }
            d_segs.iter().zip(o_segs.iter()).all(|(d, o)| {
                let o_param = o.starts_with('{') && o.ends_with('}');
                let d_param = d.starts_with('{') && d.ends_with('}');
                if o_param {
                    true
                } else if d_param {
                    false
                } else {
                    d == o
                }
            })
        })
    }

    /// Legacy simple request check (delegates to [`Self::check_request`]).
    pub fn check(
        &self,
        method: &str,
        path: &str,
        query: &str,
    ) -> Result<Arc<Operation>, Violation> {
        let empty_claims = BTreeMap::new();
        let req = ContractRequest {
            method,
            path,
            query,
            headers: &[],
            principal_id: None,
            principal_scopes: &[],
            principal_auth: None,
            claims: &empty_claims,
            require_verified_principal: true,
        };
        self.check_request(&req)
            .map(|m| m.operation)
            .map_err(ContractDeviation::into_violation)
    }

    /// Full inline Contract-Driven request evaluation returning the first
    /// non-advisory deviation as `Err` (backward-compatible convenience wrapper
    /// over [`Self::evaluate_request`]).
    pub fn check_request(
        &self,
        req: &ContractRequest<'_>,
    ) -> Result<MatchedOperation, ContractDeviation> {
        let outcome = self.evaluate_request(req);
        if let Some(first) = outcome
            .deviations
            .into_iter()
            .find(|d| d.kind != DeviationKind::DeprecatedOrZombie)
        {
            return Err(first);
        }
        Ok(outcome
            .matched
            .expect("no non-advisory deviations implies a matched operation"))
    }

    /// Complete non-short-circuiting Contract-Driven request evaluation:
    /// 1. `PathTrie` routing (`UnknownEndpoint` 404/405)
    /// 2. `AuthContract` & BFLA scopes (`AuthViolation` 401 / `BflaScopeViolation` 403)
    /// 3. **Parameter Location Conflict** across path/query/header/cookie & case-insensitive HPP
    /// 4. Typed `path`, `query`, `header`, `cookie` validation (#141) + `ClaimBinding` (`x-wafi-bind`)
    /// 5. `DeprecatedOrZombie` advisory when `op.deprecated == true`
    ///
    /// Always populates `outcome.matched` once routing succeeds so `detect`-mode
    /// deviations cannot skip downstream body, sequence, or BOLA enforcement.
    pub fn evaluate_request(&self, req: &ContractRequest<'_>) -> CheckOutcome {
        let Some((matching, raw_path_captures)) = self.trie.lookup(req.path) else {
            return CheckOutcome {
                matched: None,
                deviations: vec![ContractDeviation::new(
                    DeviationKind::UnknownEndpoint,
                    404,
                    format!("{}: not in the API description", req.path),
                )],
            };
        };
        let method_up = req.method.to_ascii_uppercase();
        let eff_method = if method_up == "HEAD" && !matching.iter().any(|o| o.method == "HEAD") {
            "GET"
        } else {
            method_up.as_str()
        };
        let Some(op) = matching.iter().find(|o| o.method == eff_method).cloned() else {
            return CheckOutcome {
                matched: None,
                deviations: vec![ContractDeviation::new(
                    DeviationKind::UnknownEndpoint,
                    405,
                    format!(
                        "{} {}: method not in the API description",
                        req.method, req.path
                    ),
                )],
            };
        };

        let mut deviations: Vec<ContractDeviation> = Vec::new();

        // 2. AuthContract & BFLA scope enforcement (API2 & API5).
        //    Evaluate each OpenAPI `SecurityRequirement` OR-branch atomically so
        //    a single branch must satisfy BOTH its authenticating scheme(s)
        //    (AND semantics inside the branch) AND its required scopes.
        if let AuthContract::Required(ref requirements) = op.auth {
            let allow_oauth_on_http_bearer = !self
                .security_schemes
                .values()
                .any(|k| matches!(k, SecuritySchemeKind::OAuth2OrOidc))
                && !(requirements.len() > 1
                    && requirements
                        .iter()
                        .any(|b| b.schemes.iter().any(|(_, s)| !s.is_empty())));
            let mut matched_any_scheme_branch = false;
            let mut matched_branch_with_scopes = false;
            for branch in requirements {
                if self.branch_schemes_satisfied(branch, req, allow_oauth_on_http_bearer) {
                    matched_any_scheme_branch = true;
                    let scopes_ok = branch.schemes.iter().all(|(_, needed_scopes)| {
                        needed_scopes.iter().all(|s| {
                            req.principal_scopes
                                .iter()
                                .any(|held| held == s || held == "*")
                        })
                    });
                    if scopes_ok {
                        matched_branch_with_scopes = true;
                        break;
                    }
                }
            }
            if !matched_any_scheme_branch {
                deviations.push(ContractDeviation::new(
                    DeviationKind::AuthViolation,
                    401,
                    format!("{} {} requires authentication", op.method, op.template),
                ));
            } else if !matched_branch_with_scopes {
                deviations.push(ContractDeviation::new(
                    DeviationKind::BflaScopeViolation,
                    403,
                    format!(
                        "{} {}: caller lacks required scope for operation",
                        op.method, op.template
                    ),
                ));
            }
        }

        // Pair captured path values with `{param}` names from `op.template`.
        // `req.path` is already percent-decoded once by `normalize_path`; do NOT
        // run form decoding (which would truncate at `&`, convert `+` to space,
        // and double-decode `%XX`).
        let mut path_values: Vec<(String, String)> = Vec::new();
        let mut cap_iter = raw_path_captures.into_iter();
        for seg in op.template.trim_end_matches('/').split('/').skip(1) {
            if let Some(pname) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                && let Some(raw_val) = cap_iter.next()
            {
                path_values.push((pname.to_string(), raw_val.to_string()));
            }
        }

        // Parse query parameters preserving duplicates so HPP conflicts are caught.
        let mut query_values: Vec<(String, String)> = Vec::new();
        for pair in req.query.split('&').filter(|p| !p.is_empty()) {
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = bola::decode_query_component(raw_k);
            let v = bola::decode_query_component(raw_v);
            query_values.push((k, v));
        }

        // Parse all Cookie headers once for cross-location conflict + cookie validation.
        let mut cookie_pairs: Vec<(&str, &str)> = Vec::new();
        for (hk, hv) in req.headers {
            if hk.eq_ignore_ascii_case("cookie") {
                for part in hv.split(';') {
                    if let Some((ck, cv)) = part.trim().split_once('=') {
                        let ck = ck.trim();
                        if !ck.is_empty() {
                            cookie_pairs.push((ck, cv.trim()));
                        }
                    }
                }
            }
        }

        // 3. Parameter Location Conflict / BOLA Pollution (Cloudflare BOLA #2):
        //    (a) Declared `path` parameter conflicting with query, header, or cookie.
        let mut recorded_conflict = false;
        for (pname, pval) in &path_values {
            for (qk, qv) in &query_values {
                if qk.eq_ignore_ascii_case(pname) && qv != pval {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "BOLA parameter pollution: path parameter {pname:?} conflicts with query value"
                        ),
                    ));
                    recorded_conflict = true;
                    break;
                }
            }
            for (hk, hv) in req.headers {
                if hk.eq_ignore_ascii_case(pname) && hv.trim() != pval {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "BOLA parameter pollution: path parameter {pname:?} conflicts with header value"
                        ),
                    ));
                    recorded_conflict = true;
                    break;
                }
            }
            for &(ck, cv) in &cookie_pairs {
                if ck.eq_ignore_ascii_case(pname) && cv != pval {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "BOLA parameter pollution: path parameter {pname:?} conflicts with cookie value"
                        ),
                    ));
                    recorded_conflict = true;
                    break;
                }
            }
        }
        //    (b) Case-insensitive duplicate query parameter conflict (`?id=1&ID=2`),
        //        skipping declared exploded array parameters (`?tag=a&tag=b`, #141).
        'hpp: for (i, (k1, v1)) in query_values.iter().enumerate() {
            let is_exploded_array = op
                .query_params
                .iter()
                .any(|qp| qp.name == *k1 && qp.allows_repeated_query());
            for (k2, v2) in &query_values[i + 1..] {
                if is_exploded_array && k1 == k2 {
                    continue;
                }
                if k1.eq_ignore_ascii_case(k2) && v1 != v2 {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "parameter pollution: duplicate query parameter {k1:?} with conflicting values"
                        ),
                    ));
                    recorded_conflict = true;
                    break 'hpp;
                }
            }
        }
        //    (c) Declared `query` object-slot parameter conflicting with ANY header or cookie.
        if !recorded_conflict {
            'qconf: for qp in &op.query_params {
                let header_declared = op
                    .header_params
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case(&qp.name));
                let cookie_declared = op
                    .cookie_params
                    .iter()
                    .any(|c| c.name.eq_ignore_ascii_case(&qp.name));
                for (qk, qv) in &query_values {
                    if !qk.eq_ignore_ascii_case(&qp.name) {
                        continue;
                    }
                    if !header_declared {
                        for (hk, hv) in req.headers {
                            if hk.eq_ignore_ascii_case(&qp.name) && hv.trim() != qv {
                                deviations.push(ContractDeviation::new(
                                    DeviationKind::ParamLocationConflict,
                                    400,
                                    format!(
                                        "BOLA parameter pollution: query parameter {:?} conflicts with header value",
                                        qp.name
                                    ),
                                ));
                                break 'qconf;
                            }
                        }
                    }
                    if !cookie_declared {
                        for &(ck, cv) in &cookie_pairs {
                            if ck.eq_ignore_ascii_case(&qp.name) && cv != qv {
                                deviations.push(ContractDeviation::new(
                                    DeviationKind::ParamLocationConflict,
                                    400,
                                    format!(
                                        "BOLA parameter pollution: query parameter {:?} conflicts with cookie value",
                                        qp.name
                                    ),
                                ));
                                break 'qconf;
                            }
                        }
                    }
                }
            }
        }

        // 4. Typed Path parameter validation + ClaimBinding (`x-wafi-bind`).
        for ps in &op.path_params {
            if let Some((_, val)) = path_values.iter().find(|(n, _)| n == &ps.name) {
                if let Err(msg) = ps.validate_values(&[val.as_str()]) {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamValidation,
                        400,
                        msg,
                    ));
                }
                if let Some(bind) = &ps.claim_bind
                    && let Err(d) = check_claim_binding(bind, &ps.name, val, req)
                {
                    deviations.push(d);
                }
            }
        }

        // 5. Query parameter presence, schema drift, typed scalar/array validation, and ClaimBinding.
        for (qk, _) in &query_values {
            if !op.query_params.iter().any(|qp| qp.name == *qk) && !self.is_security_query_param(qk)
            {
                deviations.push(ContractDeviation::new(
                    DeviationKind::SchemaDrift,
                    400,
                    format!("query parameter {qk:?} not in the API description"),
                ));
            }
        }
        for qp in &op.query_params {
            let vals: Vec<&str> = query_values
                .iter()
                .filter(|(k, _)| k == &qp.name)
                .map(|(_, v)| v.as_str())
                .collect();
            if vals.is_empty() {
                if qp.required {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamValidation,
                        400,
                        format!("query parameter {:?} is required", qp.name),
                    ));
                }
            } else {
                if let Err(msg) = qp.validate_values(&vals) {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamValidation,
                        400,
                        msg,
                    ));
                }
                if let Some(bind) = &qp.claim_bind {
                    for &val in &vals {
                        if let Err(d) = check_claim_binding(bind, &qp.name, val, req) {
                            deviations.push(d);
                            break;
                        }
                    }
                }
            }
        }

        // 6. Declared Header & Cookie parameter validation + ClaimBinding across
        //    ALL occurrences (rejecting duplicate scalar headers/cookies).
        for hp in &op.header_params {
            let vals: Vec<&str> = req
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(&hp.name))
                .map(|(_, v)| v.trim())
                .collect();
            if vals.is_empty() {
                if hp.required {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamValidation,
                        400,
                        format!("header parameter {:?} is required", hp.name),
                    ));
                }
            } else {
                if vals.len() > 1 && hp.array.is_none() {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "parameter pollution: duplicate header parameter {:?}",
                            hp.name
                        ),
                    ));
                }
                if let Err(msg) = hp.validate_values(&vals) {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamValidation,
                        400,
                        msg,
                    ));
                }
                if let Some(bind) = &hp.claim_bind {
                    for &val in &vals {
                        if let Err(d) = check_claim_binding(bind, &hp.name, val, req) {
                            deviations.push(d);
                            break;
                        }
                    }
                }
            }
        }
        for cp in &op.cookie_params {
            let vals: Vec<&str> = cookie_pairs
                .iter()
                .filter(|(ck, _)| *ck == cp.name)
                .map(|(_, cv)| *cv)
                .collect();
            if vals.is_empty() {
                if cp.required {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamValidation,
                        400,
                        format!("cookie parameter {:?} is required", cp.name),
                    ));
                }
            } else {
                if vals.len() > 1 && cp.array.is_none() {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "parameter pollution: duplicate cookie parameter {:?}",
                            cp.name
                        ),
                    ));
                }
                if let Err(msg) = cp.validate_values(&vals) {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamValidation,
                        400,
                        msg,
                    ));
                }
                if let Some(bind) = &cp.claim_bind {
                    for &val in &vals {
                        if let Err(d) = check_claim_binding(bind, &cp.name, val, req) {
                            deviations.push(d);
                            break;
                        }
                    }
                }
            }
        }

        let mut advisories = Vec::new();
        if op.deprecated {
            let dep = ContractDeviation::new(
                DeviationKind::DeprecatedOrZombie,
                410,
                format!(
                    "{} {} is marked deprecated in the API contract",
                    op.method, op.template
                ),
            );
            advisories.push(dep.clone());
            deviations.push(dep);
        }

        CheckOutcome {
            matched: Some(MatchedOperation {
                operation: op,
                path_values,
                query_values,
                advisories,
            }),
            deviations,
        }
    }

    fn branch_schemes_satisfied(
        &self,
        branch: &SecurityRequirement,
        req: &ContractRequest<'_>,
        allow_oauth_on_http_bearer: bool,
    ) -> bool {
        if req.principal_id.is_none() {
            return !req.require_verified_principal
                && self.headers_satisfy_scheme_presence(branch, req.headers, req.query);
        }
        if branch.schemes.is_empty() {
            return true;
        }
        if let Some(method) = req.principal_auth {
            if req.require_verified_principal {
                // Every scheme in an AND-branch must be backed by a verified
                // authentication method; never allow unverified header presence
                // to satisfy a secondary factor in strict mode.
                return branch.schemes.iter().all(|(name, _)| {
                    scheme_matches_verified_method(
                        self.security_schemes.get(name),
                        method,
                        allow_oauth_on_http_bearer,
                    )
                });
            }
            let mut matched_verified = false;
            for (name, _) in &branch.schemes {
                let kind = self.security_schemes.get(name);
                if scheme_matches_verified_method(kind, method, allow_oauth_on_http_bearer) {
                    matched_verified = true;
                } else if branch.schemes.len() == 1
                    || !single_scheme_present(kind, req.headers, req.query)
                {
                    return false;
                }
            }
            return matched_verified;
        }
        // Fail closed on MutualTls / Unknown / undefined schemes whenever
        // components.securitySchemes is populated.
        if !self.security_schemes.is_empty()
            && !branch.schemes.iter().all(|(n, _)| {
                self.security_schemes.get(n).is_some_and(|k| {
                    !matches!(
                        k,
                        SecuritySchemeKind::MutualTls | SecuritySchemeKind::Unknown
                    )
                })
            })
        {
            return false;
        }
        // Fallback when `principal_auth` is not populated (external
        // authenticators, direct unit tests): when the request carries the
        // credentials of any declared scheme, only branches whose schemes are
        // all present match; without any, the authenticator's principal
        // stands. The test was any header or query string, so a query
        // (`?page=1`) or an `Accept` header alone changed the verdict: the
        // same caller passed on `/orders/42` and got 401 on `/orders?page=1`.
        let credentials_present = self
            .security_schemes
            .values()
            .any(|kind| single_scheme_present(Some(kind), req.headers, req.query));
        if credentials_present
            && branch
                .schemes
                .iter()
                .all(|(n, _)| self.security_schemes.contains_key(n))
        {
            return self.headers_satisfy_scheme_presence(branch, req.headers, req.query);
        }
        true
    }

    /// A query parameter that carries an `apiKey` credential (`in: query`):
    /// part of the security requirements, which OpenAPI does not list
    /// among the parameters.
    fn is_security_query_param(&self, name: &str) -> bool {
        self.security_schemes
            .values()
            .any(|k| matches!(k, SecuritySchemeKind::ApiKeyQuery(n) if n == name))
    }

    fn headers_satisfy_scheme_presence(
        &self,
        req: &SecurityRequirement,
        headers: &[(String, String)],
        query: &str,
    ) -> bool {
        req.schemes
            .iter()
            .all(|(name, _)| single_scheme_present(self.security_schemes.get(name), headers, query))
    }
}

fn scheme_matches_verified_method(
    kind: Option<&SecuritySchemeKind>,
    method: crate::ext::VerifiedAuthMethod,
    allow_oauth_on_http_bearer: bool,
) -> bool {
    use crate::ext::VerifiedAuthMethod;
    match (method, kind) {
        (_, None) | (_, Some(SecuritySchemeKind::MutualTls | SecuritySchemeKind::Unknown)) => false,
        (VerifiedAuthMethod::Other, Some(_)) => true,
        (VerifiedAuthMethod::ApiKeyHeader, Some(SecuritySchemeKind::ApiKeyHeader(_))) => true,
        (VerifiedAuthMethod::ApiKeyBearer, Some(SecuritySchemeKind::HttpBearer)) => true,
        (VerifiedAuthMethod::OAuth2Bearer, Some(SecuritySchemeKind::OAuth2OrOidc)) => true,
        (VerifiedAuthMethod::OAuth2Bearer, Some(SecuritySchemeKind::HttpBearer)) => {
            allow_oauth_on_http_bearer
        }
        _ => false,
    }
}

fn single_scheme_present(
    kind: Option<&SecuritySchemeKind>,
    headers: &[(String, String)],
    query: &str,
) -> bool {
    match kind {
        Some(SecuritySchemeKind::HttpBearer) => headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization")
                && v.trim()
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
                && v.trim().len() > 7
        }),
        Some(SecuritySchemeKind::HttpBasic) => headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization")
                && v.trim()
                    .get(..6)
                    .is_some_and(|p| p.eq_ignore_ascii_case("basic "))
                && v.trim().len() > 6
        }),
        Some(SecuritySchemeKind::ApiKeyHeader(hdr)) => headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(hdr) && !v.trim().is_empty()),
        Some(SecuritySchemeKind::ApiKeyQuery(qp)) => query.split('&').any(|p| {
            p.split_once('=').is_some_and(|(raw_k, raw_v)| {
                let k = bola::decode_query_component(raw_k);
                let v = bola::decode_query_component(raw_v);
                k == *qp && !v.is_empty()
            })
        }),
        Some(SecuritySchemeKind::ApiKeyCookie(ck)) => headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("cookie")
                && v.split(';').any(|p| {
                    p.trim()
                        .split_once('=')
                        .is_some_and(|(cn, cv)| cn.trim() == ck && !cv.trim().is_empty())
                })
        }),
        Some(SecuritySchemeKind::OAuth2OrOidc) => headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && !v.trim().is_empty()),
        Some(SecuritySchemeKind::MutualTls | SecuritySchemeKind::Unknown) | None => false,
    }
}

fn check_claim_binding(
    bind: &ClaimBinding,
    param_name: &str,
    param_val: &str,
    req: &ContractRequest<'_>,
) -> Result<(), ContractDeviation> {
    if bind.bypass_scopes.iter().any(|s| {
        req.principal_scopes
            .iter()
            .any(|held| held == s || held == "*")
    }) {
        return Ok(());
    }
    let expected = match bind.source.as_str() {
        "principal.id" | "principal.sub" => req.principal_id,
        other => other
            .strip_prefix("claim:")
            .and_then(|k| req.claims.get(k).map(String::as_str)),
    };
    match expected {
        Some(exp) if exp == param_val => Ok(()),
        Some(_) => Err(ContractDeviation::new(
            DeviationKind::ClaimBindingMismatch,
            403,
            format!(
                "1-shot BOLA denied: parameter {param_name:?} does not match bound identity claim {:?}",
                bind.source
            ),
        )),
        None => Err(ContractDeviation::new(
            DeviationKind::ClaimBindingMismatch,
            403,
            format!(
                "1-shot BOLA denied: bound identity claim {:?} missing for parameter {param_name:?}",
                bind.source
            ),
        )),
    }
}

impl Operation {
    /// Whether `status` is permitted by this operation's declared OpenAPI
    /// `responses` (exact code, `2XX` class, or `DEFAULT`).
    pub fn allows_status(&self, status: u16) -> bool {
        if self.response_statuses.is_empty() {
            return true;
        }
        let exact = status.to_string();
        let class = format!("{}XX", status / 100);
        self.response_statuses.contains(&exact)
            || self.response_statuses.contains(&class)
            || self.response_statuses.contains("DEFAULT")
    }

    /// Legacy request body check (delegates to [`Self::check_body_contract`]).
    pub fn check_body(&self, content_type: Option<&str>, body: &[u8]) -> Result<(), Violation> {
        self.check_body_contract(content_type, body, &[], &[])
            .map_err(ContractDeviation::into_violation)
    }

    /// Full Contract-Driven request body check returning the first deviation
    /// (convenience wrapper over [`Self::evaluate_body_contract`]).
    pub fn check_body_contract(
        &self,
        content_type: Option<&str>,
        body: &[u8],
        path_values: &[(String, String)],
        query_values: &[(String, String)],
    ) -> Result<(), ContractDeviation> {
        match self
            .evaluate_body_contract(content_type, body, path_values, query_values)
            .into_iter()
            .next()
        {
            Some(first) => Err(first),
            None => Ok(()),
        }
    }

    /// Non-short-circuiting Contract-Driven request body evaluation:
    /// - Required body & declared Content-Type (`SchemaDrift` 415)
    /// - Strict unique-key JSON parsing (`ParamValidation` 400)
    /// - **Body-vs-Path/Query Parameter Location Conflict** (`ParamLocationConflict` 400)
    /// - **BOPLA `readOnly: true` Mass Assignment** (`ReadOnlyMassAssignment` 400)
    /// - Full JSON Schema validation (`ParamValidation` 400)
    ///
    /// Evaluates ALL applicable checks so a `detect`/`ignore`-mode `SchemaDrift`
    /// (e.g. `Content-Type: text/plain` carrying a JSON payload) or missing body
    /// schema can never mask a `block`-mode `ReadOnlyMassAssignment`,
    /// `ParamLocationConflict`, or `ParamValidation` deviation.
    pub fn evaluate_body_contract(
        &self,
        content_type: Option<&str>,
        body: &[u8],
        path_values: &[(String, String)],
        query_values: &[(String, String)],
    ) -> Vec<ContractDeviation> {
        let mut deviations: Vec<ContractDeviation> = Vec::new();
        if body.is_empty() {
            if self.body_required {
                deviations.push(ContractDeviation::new(
                    DeviationKind::ParamValidation,
                    400,
                    "a request body is required",
                ));
            }
            return deviations;
        }
        let ct_essence = content_type.map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or(ct)
                .trim()
                .to_ascii_lowercase()
        });
        let mut ct_drift_recorded = false;
        if !self.body_content_types.is_empty() {
            let allowed = ct_essence.as_deref().is_some_and(|ct| {
                self.body_content_types.contains(ct)
                    || (ct.ends_with("+json")
                        && self.body_content_types.contains("application/json"))
            });
            if !allowed {
                ct_drift_recorded = true;
                deviations.push(ContractDeviation::new(
                    DeviationKind::SchemaDrift,
                    415,
                    if self.body_content_types.contains("application/json")
                        && self.body_content_types.len() == 1
                    {
                        "the API takes application/json".to_string()
                    } else {
                        format!(
                            "undeclared Content-Type {:?} (allowed: {:?})",
                            ct_essence.as_deref().unwrap_or(""),
                            self.body_content_types
                        )
                    },
                ));
            }
        }
        let is_json_ct = ct_essence
            .as_deref()
            .is_some_and(sensitive::is_json_content_type);
        if self.body.is_some() && !is_json_ct && !ct_drift_recorded {
            deviations.push(ContractDeviation::new(
                DeviationKind::SchemaDrift,
                415,
                "the API takes application/json",
            ));
        }

        // Attempt JSON parsing whenever the Content-Type is JSON, a body schema
        // is declared, or the payload looks like a JSON object/array (so sending
        // `Content-Type: text/plain` with `{"role":"admin"}` cannot bypass
        // `ReadOnlyMassAssignment` or `ParamLocationConflict` when `SchemaDrift`
        // is `detect`/`ignore`).
        let trimmed_body = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
        let first_non_ws = trimmed_body.iter().find(|b| !b.is_ascii_whitespace());
        let looks_like_json = matches!(first_non_ws, Some(b'{' | b'['));
        if !is_json_ct && self.body.is_none() && !looks_like_json {
            return deviations;
        }

        let mut schema_errors_out: Option<Vec<String>> = None;
        if let Some(validator) = &self.body {
            if is_json_ct || looks_like_json {
                match validator.errors_json(trimmed_body, 5) {
                    Ok(errs) => {
                        if !errs.is_empty() {
                            schema_errors_out =
                                Some(errs.iter().map(|e| format!("{}: {e}", e.path)).collect());
                        }
                    }
                    Err(e) => {
                        deviations.push(ContractDeviation::new(
                            DeviationKind::ParamValidation,
                            400,
                            format!("invalid JSON: {e}"),
                        ));
                    }
                }
            }
        } else if is_json_ct && let Err(e) = wafi_common::json::from_slice_unique(trimmed_body) {
            deviations.push(ContractDeviation::new(
                DeviationKind::ParamValidation,
                400,
                format!("invalid JSON: {e}"),
            ));
        }

        let url_params: Vec<(&str, &str)> = path_values
            .iter()
            .chain(query_values.iter())
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let raw_scan =
            scan_raw_json_body_contract(trimmed_body, &url_params, &self.read_only_paths);
        if let Some(conflict_msg) = raw_scan.conflict_detail {
            deviations.push(ContractDeviation::new(
                DeviationKind::ParamLocationConflict,
                400,
                conflict_msg,
            ));
        }
        if let Some(field) = raw_scan.flagged_field {
            deviations.push(ContractDeviation::new(
                DeviationKind::ReadOnlyMassAssignment,
                400,
                format!("mass assignment denied: field {field:?} is readOnly in the API contract"),
            ));
        }

        if let Some(errors) = schema_errors_out {
            deviations.push(ContractDeviation::new(
                DeviationKind::ParamValidation,
                400,
                errors.join("; "),
            ));
        }
        deviations
    }

    /// Check response status, Content-Type, and `writeOnly: true` BOPLA data
    /// exposure against the compiled ResponseContract.
    pub fn check_response_contract(
        &self,
        status: u16,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Vec<ContractDeviation> {
        let mut out = Vec::new();
        if !self.allows_status(status) {
            out.push(ContractDeviation::new(
                DeviationKind::SchemaDrift,
                status,
                format!(
                    "undeclared response status {status} on {} {}",
                    self.method, self.template
                ),
            ));
        }
        if !self.response_content_types.is_empty()
            && let Some(ct) = content_type
        {
            let essence = ct
                .split(';')
                .next()
                .unwrap_or(ct)
                .trim()
                .to_ascii_lowercase();
            if !essence.is_empty()
                && !self.response_content_types.contains(&essence)
                && !(essence.ends_with("+json")
                    && self.response_content_types.contains("application/json"))
            {
                out.push(ContractDeviation::new(
                    DeviationKind::SchemaDrift,
                    status,
                    format!(
                        "undeclared response Content-Type {essence:?} on {} {}",
                        self.method, self.template
                    ),
                ));
            }
        }
        if !self.write_only_paths.is_empty()
            && let Some(bytes) = body
            && !bytes.is_empty()
        {
            let trimmed = bytes
                .strip_prefix(&[0xEF, 0xBB, 0xBF])
                .unwrap_or(bytes)
                .trim_ascii();
            let is_ndjson = content_type.is_some_and(crate::api::sensitive::is_ndjson_content_type);
            let is_json_ct = content_type.is_some_and(crate::api::sensitive::is_json_content_type);
            let mut leaked_field: Option<String> = None;
            let mut malformed_or_truncated = false;
            if is_ndjson {
                for raw_line in trimmed.split(|&b| b == b'\n') {
                    let line = raw_line.trim_ascii();
                    if line.is_empty() {
                        continue;
                    }
                    let scan = scan_raw_json_body_contract(line, &[], &self.write_only_paths);
                    if let Some(field) = scan.flagged_field {
                        leaked_field = Some(field);
                        break;
                    }
                    if scan.parse_error || scan.truncated {
                        malformed_or_truncated = true;
                    }
                }
            } else if !trimmed.is_empty() {
                let scan = scan_raw_json_body_contract(trimmed, &[], &self.write_only_paths);
                leaked_field = scan.flagged_field;
                malformed_or_truncated = scan.parse_error || scan.truncated;
            }
            if let Some(field) = leaked_field {
                out.push(ContractDeviation::new(
                    DeviationKind::WriteOnlyDataExposure,
                    status,
                    format!(
                        "BOPLA excessive data exposure: writeOnly field {field:?} leaked by {} {}",
                        self.method, self.template
                    ),
                ));
            } else if malformed_or_truncated
                && (is_json_ct || matches!(trimmed.first(), Some(b'{' | b'[')))
            {
                out.push(ContractDeviation::new(
                    DeviationKind::WriteOnlyDataExposure,
                    status,
                    format!(
                        "BOPLA fail-closed: malformed or overly nested JSON response on writeOnly-protected endpoint {} {}",
                        self.method, self.template
                    ),
                ));
            }
        }
        out
    }
}

/// Load an OpenAPI 3.x document (JSON or YAML) from disk without compiling it yet.
pub fn load_openapi_doc(path: &Path) -> anyhow::Result<Value> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_openapi_text(&text).with_context(|| format!("OpenAPI description {}", path.display()))
}

/// Parse an OpenAPI 3.x document from JSON or YAML text.
pub fn parse_openapi_text(text: &str) -> anyhow::Result<Value> {
    if text.trim_start().starts_with('{') {
        Ok(wafi_common::json::from_str(text)?)
    } else {
        Ok(wafi_common::yaml::to_json(text)?)
    }
}

fn empty_openapi_doc(title: &str) -> Value {
    json!({
        "openapi": "3.0.3",
        "info": {"title": title, "version": "runtime"},
        "paths": {},
    })
}

fn doc_server_base_path(doc: &Value) -> String {
    doc["servers"][0]["url"]
        .as_str()
        .map(|url| {
            let path = match url.find("://") {
                Some(i) => url[i + 3..].find('/').map_or("", |j| &url[i + 3 + j..]),
                None => url,
            };
            path.trim_end_matches('/').to_string()
        })
        .unwrap_or_default()
}

fn normalize_path_for_doc(doc: &Value, raw_path: &str) -> String {
    let base = doc_server_base_path(doc);
    if !base.is_empty()
        && let Some(stripped) = raw_path.strip_prefix(&base)
        && (stripped.is_empty() || stripped.starts_with('/'))
    {
        return if stripped.is_empty() {
            "/".to_string()
        } else {
            stripped.to_string()
        };
    }
    raw_path.to_string()
}

fn merge_custom_endpoint(doc: &mut Value, ep: &CustomEndpointSpec) -> anyhow::Result<()> {
    let (method, raw_path, op_val) = ep.to_openapi_operation()?;
    if doc["openapi"].as_str().is_none() {
        *doc = empty_openapi_doc("custom");
    }
    let path = normalize_path_for_doc(doc, &raw_path);
    if doc.get("paths").and_then(Value::as_object).is_none() {
        doc["paths"] = json!({});
    }
    let paths = doc["paths"]
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("contract paths must be an object"))?;
    let entry = paths.entry(path).or_insert_with(|| json!({}));
    if !entry.is_object() {
        *entry = json!({});
    }
    if let Some(obj) = entry.as_object_mut() {
        obj.insert(method, op_val);
    }
    if ep.auth_required == Some(true) {
        if doc.get("components").and_then(Value::as_object).is_none() {
            doc["components"] = json!({});
        }
        if doc["components"]
            .get("securitySchemes")
            .and_then(Value::as_object)
            .is_none()
        {
            doc["components"]["securitySchemes"] = json!({});
        }
        if let Some(schemes) = doc["components"]["securitySchemes"].as_object_mut()
            && !schemes.contains_key("customAuth")
        {
            schemes.insert(
                "customAuth".to_string(),
                json!({"type": "http", "scheme": "bearer"}),
            );
        }
    }
    Ok(())
}

/// A site's live API state (hot-reloadable contract + discovery + BOLA).
pub struct SiteApi {
    pub config: ApiConfig,
    pub inventory: Inventory,
    /// Lock-free active compiled `ApiContract` (swapped atomically on runtime
    /// contract PUT or custom endpoint add/delete).
    pub spec: CurrentOption<Spec>,
    /// Source OpenAPI 3.x JSON document backing `spec` so single-endpoint
    /// runtime upserts/deletes recompile cleanly and export back to OpenAPI.
    doc: Mutex<Option<Value>>,
    /// Optional atomic persistence path (`<state_dir>/api-contracts/<site>.json`)
    /// so runtime custom endpoints & contract updates survive gateway restarts.
    persist_path: Option<PathBuf>,
    pub bola: Option<BolaTracker>,
    pub sensitive: Option<SensitiveDataScanner>,
    pub graphql: Option<GraphQlGuard>,
    pub grpc: Option<GrpcGuard>,
    /// [`ApiConfig::files_digest`] when built by [`SiteApi::reuse_or_build`].
    sources: [u8; 32],
}

impl SiteApi {
    /// `previous` (the site's API protection in force) when `config` and
    /// the files it names are what it was built from, keeping its state
    /// (inventory, BOLA trackers, runtime contract edits, the sensitive
    /// data baselines); otherwise a new one, which starts with only the
    /// contract edits persisted at `persist_path` (taking precedence over
    /// `openapi` and `endpoints`, as after a restart).
    pub fn reuse_or_build(
        config: &ApiConfig,
        persist_path: Option<PathBuf>,
        previous: Option<&Arc<SiteApi>>,
    ) -> anyhow::Result<Arc<Self>> {
        let sources = config.files_digest();
        if let Some(previous) = previous
            && previous.config == *config
            && previous.sources == sources
            && previous.persist_path == persist_path
        {
            return Ok(previous.clone());
        }
        let mut built = Self::with_persist_path(config.clone(), persist_path)?;
        built.sources = sources;
        Ok(Arc::new(built))
    }

    pub fn new(config: ApiConfig) -> anyhow::Result<Self> {
        Self::with_persist_path(config, None)
    }

    /// Construct a [`SiteApi`] with optional durable runtime contract storage.
    /// If `persist_path` already exists on disk, it takes precedence over
    /// `config.openapi` (preserving operator runtime edits across restarts).
    pub fn with_persist_path(
        config: ApiConfig,
        persist_path: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        let mut doc_opt = match persist_path.as_deref().filter(|p| p.exists()) {
            Some(saved) => Some(load_openapi_doc(saved)?),
            None => config
                .openapi
                .as_deref()
                .map(load_openapi_doc)
                .transpose()?,
        };
        if !config.endpoints.is_empty() && persist_path.as_deref().is_none_or(|p| !p.exists()) {
            let doc = doc_opt.get_or_insert_with(|| empty_openapi_doc("inline"));
            for ep in &config.endpoints {
                merge_custom_endpoint(doc, ep)?;
            }
        }
        let compiled = doc_opt
            .as_ref()
            .map(Spec::compile)
            .transpose()?
            .map(Arc::new);
        Self::build(config, compiled, doc_opt, persist_path)
    }

    /// Construct a [`SiteApi`] directly from an OpenAPI JSON [`Value`].
    pub fn from_doc(config: ApiConfig, mut doc: Value) -> anyhow::Result<Self> {
        for ep in &config.endpoints {
            merge_custom_endpoint(&mut doc, ep)?;
        }
        let compiled = Arc::new(Spec::compile(&doc)?);
        Self::build(config, Some(compiled), Some(doc), None)
    }

    /// Construct a [`SiteApi`] directly from an already-compiled [`Spec`].
    pub fn with_spec(config: ApiConfig, spec: Option<Spec>) -> anyhow::Result<Self> {
        Self::build(config, spec.map(Arc::new), None, None)
    }

    /// The parts `config` turns on (a part whose `mode` is `off` is not
    /// built), with the contract's BOLA overrides.
    fn build(
        config: ApiConfig,
        compiled: Option<Arc<Spec>>,
        doc: Option<Value>,
        persist_path: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        let bola = match config.bola.clone().filter(|b| b.mode.is_on()) {
            Some(bcfg) => {
                let tracker = BolaTracker::compile(bcfg)?;
                let overrides = compiled
                    .as_deref()
                    .map(Spec::bola_overrides)
                    .unwrap_or_default();
                Some(tracker.with_contract_overrides(overrides)?)
            }
            None => None,
        };
        let sensitive = config
            .sensitive_data
            .clone()
            .filter(|s| s.mode != SensitiveDataMode::Off)
            .map(SensitiveDataScanner::compile)
            .transpose()?;
        let graphql = config
            .graphql
            .clone()
            .filter(|g| g.mode.is_on())
            .map(GraphQlGuard::compile)
            .transpose()?;
        let grpc = config
            .grpc
            .clone()
            .filter(|g| g.mode.is_on())
            .map(GrpcGuard::compile)
            .transpose()?;
        Ok(Self {
            config,
            inventory: Inventory::default(),
            spec: CurrentOption::new(compiled),
            doc: Mutex::new(doc),
            persist_path,
            bola,
            sensitive,
            graphql,
            grpc,
            sources: [0; 32],
        })
    }

    fn persist_doc(&self, doc: &Value) -> anyhow::Result<()> {
        let Some(path) = &self.persist_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let bytes = wafi_common::json::to_vec_pretty(doc)?;
        wafi_common::util::atomic_write(path, &bytes, 0o600)
            .with_context(|| format!("persisting API contract to {}", path.display()))
    }

    /// Lock-free snapshot of the currently active compiled [`Spec`].
    pub fn current_spec(&self) -> Option<Arc<Spec>> {
        self.spec.load_full()
    }

    /// Snapshot of the source OpenAPI 3.x document currently active.
    pub fn current_doc(&self) -> Option<Value> {
        self.doc.lock().unwrap().clone()
    }

    /// Atomically validate, compile, persist (when configured), and hot-swap
    /// the site's entire OpenAPI 3.x contract at runtime (zero restart).
    pub fn replace_contract(&self, doc: Value) -> anyhow::Result<usize> {
        let compiled = Arc::new(Spec::compile(&doc)?);
        let count = compiled.operations().len();
        self.persist_doc(&doc)?;
        if let Some(bola) = &self.bola {
            bola.refresh_contract_overrides(&compiled.bola_overrides())?;
        }
        *self.doc.lock().unwrap() = Some(doc);
        self.spec.store(Some(compiled));
        Ok(count)
    }

    /// Dynamically add or update a single custom API endpoint in the live
    /// contract (validates, compiles & persists before swapping).
    pub fn upsert_endpoint(&self, ep: &CustomEndpointSpec) -> anyhow::Result<usize> {
        let mut guard = self.doc.lock().unwrap();
        let mut next_doc = guard
            .clone()
            .unwrap_or_else(|| empty_openapi_doc("runtime"));
        merge_custom_endpoint(&mut next_doc, ep)?;
        let compiled = Arc::new(Spec::compile(&next_doc)?);
        let count = compiled.operations().len();
        self.persist_doc(&next_doc)?;
        if let Some(bola) = &self.bola {
            bola.refresh_contract_overrides(&compiled.bola_overrides())?;
        }
        *guard = Some(next_doc);
        self.spec.store(Some(compiled));
        Ok(count)
    }

    /// Dynamically remove an endpoint `(method, path)` from the live contract
    /// (supports both raw OpenAPI path keys and full paths including the
    /// `servers[0].url` base prefix).
    pub fn remove_endpoint(&self, method: &str, path: &str) -> anyhow::Result<bool> {
        let method_low = method.trim().to_ascii_lowercase();
        let mut guard = self.doc.lock().unwrap();
        let Some(mut next_doc) = guard.clone() else {
            return Ok(false);
        };
        let alt_path = normalize_path_for_doc(&next_doc, path);
        let removed = if let Some(paths) = next_doc.get_mut("paths").and_then(Value::as_object_mut)
        {
            let target_key = if paths.contains_key(path) {
                Some(path.to_string())
            } else if alt_path != path && paths.contains_key(&alt_path) {
                Some(alt_path)
            } else {
                None
            };
            if let Some(key) = target_key {
                let mut found = false;
                let mut empty_item = false;
                if let Some(item) = paths.get_mut(&key).and_then(Value::as_object_mut) {
                    found = item.remove(&method_low).is_some();
                    empty_item = !METHODS.iter().any(|m| item.contains_key(m));
                }
                if found && empty_item {
                    paths.remove(&key);
                }
                found
            } else {
                false
            }
        } else {
            false
        };
        if !removed {
            return Ok(false);
        }
        let compiled = Arc::new(Spec::compile(&next_doc)?);
        self.persist_doc(&next_doc)?;
        if let Some(bola) = &self.bola {
            bola.refresh_contract_overrides(&compiled.bola_overrides())?;
        }
        *guard = Some(next_doc);
        self.spec.store(Some(compiled));
        Ok(true)
    }
}

/// The operation (and extracted path/query parameters) a request was matched to
/// (stored as a request extension between ingress guard and body proxy).
#[derive(Clone)]
pub struct ApiOperation {
    pub operation: Arc<Operation>,
    pub path_values: Vec<(String, String)>,
    pub query_values: Vec<(String, String)>,
}

impl std::ops::Deref for ApiOperation {
    type Target = Arc<Operation>;
    fn deref(&self) -> &Self::Target {
        &self.operation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two sources share one of the HLL's 64 registers about 1 time in 64;
    /// the exact `top_sources` keeps the count right for up to five.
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

    #[test]
    fn contract_files_of_renamed_sites_are_found() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-api-orphans");
        assert!(orphaned_contract_files(&dir, ["shop"]).is_empty());
        std::fs::create_dir_all(dir.join("api-contracts")).unwrap();
        for name in ["shop.json", "old-shop.json", "notes.txt"] {
            std::fs::write(dir.join("api-contracts").join(name), "{}").unwrap();
        }
        assert_eq!(
            orphaned_contract_files(&dir, ["shop", "blog"]),
            vec![dir.join("api-contracts/old-shop.json")]
        );
        assert!(orphaned_contract_files(&dir, ["shop", "old-shop"]).is_empty());
    }

    const SPEC: &str = r##"
openapi: 3.0.3
info: {title: shop, version: "1"}
servers: [{url: "https://api.example.com/v1"}]
paths:
  /orders:
    get:
      parameters:
        - {name: page, in: query}
        - $ref: "#/components/parameters/limit"
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: {$ref: "#/components/schemas/Order"}
  /orders/{id}:
    parameters: [{name: id, in: path, required: true}]
    get: {}
    delete: {}
  /orders/mine:
    get:
      parameters: [{name: token, in: query, required: true}]
components:
  parameters:
    limit: {name: limit, in: query}
  schemas:
    Order:
      type: object
      required: [item, qty]
      additionalProperties: false
      properties:
        item: {type: string}
        qty: {type: integer, minimum: 1}
"##;

    fn spec() -> Spec {
        Spec::compile(&wafi_common::yaml::to_json(SPEC).unwrap()).unwrap()
    }

    /// A path matching no template exactly is held to the one it matches
    /// without regard to ASCII case (applications that route case-blind
    /// would otherwise take an unvalidated body); an exact match, literal
    /// or parameter, wins.
    #[test]
    fn case_variants_are_held_to_the_operation() {
        let s = spec();
        for path in ["/V1/Orders", "/v1/ORDERS/", "/v1/Orders/MINE"] {
            let op = s
                .find_operation("POST", path)
                .or_else(|| s.find_operation("GET", path));
            assert!(op.is_some(), "{path}");
        }
        assert_eq!(
            s.find_operation("POST", "/V1/Orders").unwrap().template,
            "/v1/orders"
        );
        assert!(
            s.find_operation("POST", "/V1/Orders")
                .unwrap()
                .body
                .is_some()
        );
        // `mine` in another case is an `{id}` (exact, as a parameter).
        assert_eq!(
            s.find_operation("GET", "/v1/orders/MINE").unwrap().template,
            "/v1/orders/{id}"
        );
        assert_eq!(
            s.find_operation("GET", "/v1/orders/mine").unwrap().template,
            "/v1/orders/mine"
        );
        assert!(s.find_operation("GET", "/v2/orders").is_none());
    }

    #[test]
    fn requests_are_held_to_the_description() {
        let s = spec();
        assert_eq!(
            s.check("GET", "/v1/orders", "page=2&limit=10")
                .unwrap()
                .template,
            "/v1/orders"
        );
        assert_eq!(
            s.check("GET", "/v1/orders/42", "").unwrap().template,
            "/v1/orders/{id}"
        );
        assert_eq!(s.check("HEAD", "/v1/orders/42", "").unwrap().method, "GET");
        // A literal segment wins over a parameter.
        assert_eq!(
            s.check("GET", "/v1/orders/mine", "token=x")
                .unwrap()
                .template,
            "/v1/orders/mine"
        );
        assert_eq!(s.check("GET", "/v1/users", "").unwrap_err().status, 404);
        assert_eq!(s.check("GET", "/orders", "").unwrap_err().status, 404);
        assert_eq!(s.check("PUT", "/v1/orders/42", "").unwrap_err().status, 405);
        assert_eq!(
            s.check("GET", "/v1/orders", "debug=1").unwrap_err().status,
            400
        );
        assert_eq!(
            s.check("GET", "/v1/orders/mine", "").unwrap_err().status,
            400
        );
    }

    #[test]
    fn bodies_are_held_to_their_schema() {
        let s = spec();
        let post = s.check("POST", "/v1/orders", "").unwrap();
        let ok = post.check_body(Some("application/json"), br#"{"item":"book","qty":1}"#);
        assert_eq!(ok, Ok(()));
        let extra = post
            .check_body(
                Some("application/json"),
                br#"{"item":"book","qty":1,"admin":true}"#,
            )
            .unwrap_err();
        assert_eq!(extra.status, 400);
        let low = post
            .check_body(
                Some("application/json; charset=utf-8"),
                br#"{"item":"book","qty":0}"#,
            )
            .unwrap_err();
        assert!(low.reason.contains("qty"), "{}", low.reason);
        assert_eq!(
            post.check_body(Some("text/plain"), b"x")
                .unwrap_err()
                .status,
            415
        );
        assert_eq!(
            post.check_body(Some("application/json"), b"{")
                .unwrap_err()
                .status,
            400
        );
        assert_eq!(post.check_body(None, b"").unwrap_err().status, 400);
        // No schema: anything.
        let get = s.check("GET", "/v1/orders/1", "").unwrap();
        assert_eq!(get.check_body(None, b"anything"), Ok(()));
    }

    #[test]
    fn descriptions_are_checked() {
        assert!(Spec::compile(&json!({"openapi": "2.0", "paths": {}})).is_err());
        assert!(Spec::compile(&json!({"openapi": "3.1.0"})).is_err());
        assert!(Spec::compile(&json!({"openapi": "3.1.0", "paths": {"x": {}}})).is_err());
    }

    #[test]
    fn paths_become_templates() {
        assert_eq!(template("/"), "/");
        assert_eq!(template("/users/123/orders"), "/users/{id}/orders");
        assert_eq!(
            template("/files/3f2504e0-4f89-11d3-9a0c-0305e82c3301"),
            "/files/{uuid}"
        );
        assert_eq!(template("/blobs/9f1c2b3a4d5e6f708192"), "/blobs/{hex}");
        assert_eq!(template("/s/AbCdEfGh12345678IjKlMnOp"), "/s/{token}");
        assert_eq!(template("/api/v2/me"), "/api/v2/me");
    }

    #[test]
    fn discovery_records_and_exports() {
        let inv = Inventory::default();
        inv.record(10, "GET", "/users/1", "page=2&sort=asc", None, 200);
        inv.record(10, "GET", "/users/2", "page=3", None, 403);
        // Paths the site does not have are not its API.
        inv.record(10, "GET", "/wp-login.php", "", None, 404);
        inv.record(10, "DELETE", "/users", "", None, 405);
        inv.record(
            10,
            "POST",
            "/users",
            "",
            Some("application/json; charset=utf-8"),
            201,
        );
        let list = inv.list();
        let users = &list["endpoints"][0];
        assert_eq!(users["path"], "/users/{id}");
        assert_eq!(users["calls"], 2);
        assert_eq!(users["statuses"]["4xx"], 1);
        assert_eq!(users["query_params"], json!(["page", "sort"]));
        let doc = inv.openapi("shop");
        assert_eq!(doc["openapi"], "3.0.3");
        assert!(doc["paths"]["/users/{id}"]["get"].is_object());
        assert!(
            doc["paths"]["/users"]["post"]["requestBody"]["content"]["application/json"]
                .is_object()
        );
        // The draft is itself a valid description.
        let spec = Spec::compile(&doc).unwrap();
        assert!(spec.check("GET", "/users/7", "page=1").is_ok());
        assert_eq!(list["endpoints"].as_array().unwrap().len(), 2);
        // Full: an endpoint seen once makes room; established ones stay,
        // and what does not fit is counted.
        let small = Inventory::default();
        small.record(2, "GET", "/a", "", None, 200);
        small.record(2, "GET", "/a", "", None, 200);
        small.record(2, "GET", "/junk-1", "", None, 200);
        small.record(2, "GET", "/junk-2", "", None, 200);
        let paths = |inv: &Inventory| -> Vec<String> {
            let mut p: Vec<String> = inv.list()["endpoints"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["path"].as_str().unwrap().to_string())
                .collect();
            p.sort();
            p
        };
        assert_eq!(paths(&small), ["/a", "/junk-2"]);
        small.record(2, "GET", "/junk-2", "", None, 200);
        small.record(2, "GET", "/c", "", None, 200);
        assert_eq!(paths(&small), ["/a", "/junk-2"]);
        assert_eq!(small.list()["not_recorded"], 1);
    }
}
