//! `[sites.<name>.api]` configuration, custom endpoints and the contract's
//! persistence paths.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::bail;
use serde::{Deserialize, Serialize};
use wafi_common::json;
use wafi_common::json::Value;

use super::contract::{DeviationKind, METHODS};
use super::{
    BolaConfig, GraphQlSiteConfig, GrpcSiteConfig, Mode, ResourceLimits, ResponseHeaders,
    SensitiveDataConfig,
};

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// Record and learn the endpoints clients call.
    #[serde(default)]
    pub discover: bool,
    /// OpenAPI 3 description (YAML or JSON) requests are held to.
    pub openapi: Option<PathBuf>,
    /// Check JSON responses against the schema the contract declares for
    /// their status (`response_schema_violation`, detect by default; per
    /// kind: `policy`).
    #[serde(default)]
    pub response_schemas: bool,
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
    /// Quotas and size limits per operation (`[sites.<name>.api.resources]`).
    #[serde(default)]
    pub resources: Option<ResourceLimits>,
    /// What responses may grant browsers and must carry
    /// (`[sites.<name>.api.responses]`).
    #[serde(default)]
    pub responses: ResponseHeaders,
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
    pub(super) fn files_digest(&self) -> [u8; 32] {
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
            response_schemas: false,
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
            resources: None,
            responses: ResponseHeaders::default(),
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
            | DeviationKind::ResponseSchemaViolation
            | DeviationKind::SequenceViolation
            | DeviationKind::AuthPostureRegression
            | DeviationKind::CorsMisconfiguration
            | DeviationKind::SecurityHeaders => Mode::Detect,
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
