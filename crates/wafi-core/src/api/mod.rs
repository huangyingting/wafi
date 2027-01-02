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

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use wafi_common::current::CurrentOption;
use wafi_common::json::Value;

pub mod bola;
mod check;
mod config;
mod contract;
mod form;
pub mod generic;
mod inventory;
pub(crate) mod kinds;
mod openapi;
mod persist;
pub mod protocols;
pub(crate) mod resources;
mod response_schema;
pub(crate) mod selector;
pub mod sensitive;
mod shapes;

pub use bola::{
    ActorIdentity, BolaAlert, BolaBlock, BolaConfig, BolaEndpointRule, BolaReason, BolaSeverity,
    BolaTracker, EndpointBaseline, MiniHll, ObjectAccess, ProvenanceBloom, collect_cookie_header,
    extract_object_access,
};
pub use kinds::{FieldKind, Kind};
pub use protocols::{
    GraphQlGuard, GraphQlRefusal, GraphQlSiteConfig, GrpcGuard, GrpcRefusal, GrpcSiteConfig,
};
pub use resources::{Quota, ResourceLimits, ResponseHeaders};
pub use sensitive::{
    ExcessiveDataAlert, ResponseScanOutcome, SensitiveDataConfig, SensitiveDataMode,
    SensitiveDataScanner, SensitiveFieldHit, SensitiveScanResult, is_json_content_type,
    is_ndjson_content_type,
};
pub use wafi_inspect::graphql::GraphQlConfig;
pub use wafi_inspect::protobuf::{DescriptorSet, GrpcConfig};

pub use crate::mode::Mode;

pub use config::{
    ApiConfig, CustomBolaSpec, CustomEndpointSpec, CustomParamSpec, orphaned_contract_files,
    persist_path,
};
pub use contract::{
    AuthContract, CheckOutcome, ClaimBinding, ContractDeviation, ContractRequest, DeviationKind,
    MatchedOperation, ObjectSlot, Operation, ParamLocation, ParamSpec, SecurityRequirement,
    SecuritySchemeKind, Spec, Violation,
};
pub use inventory::{EndpointLifecycle, Inventory, template, template_to_path_regex};
pub(crate) use inventory::{UndeclaredBody, is_notable_api_header, template_segment};
pub use openapi::{load_openapi_doc, parse_openapi_text};
pub use persist::state_path;
pub use selector::{Problem, Reading, Selector, SelectorIn};

use contract::METHODS;
use openapi::{empty_openapi_doc, merge_custom_endpoint, normalize_path_for_doc};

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
    /// Where what is learned is kept (`persist`).
    state_path: Option<PathBuf>,
    /// The digest of the state last written there.
    saved: Mutex<[u8; 32]>,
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
    /// data baselines); otherwise a new one, which starts with the contract
    /// edits persisted at `persist_path` (taking precedence over `openapi`
    /// and `endpoints`, as after a restart) and what `previous` learned, or
    /// without one what was saved at `state_path`.
    pub fn reuse_or_build(
        config: &ApiConfig,
        persist_path: Option<PathBuf>,
        state_path: Option<PathBuf>,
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
        built.state_path = state_path;
        match previous {
            Some(previous) => built.adopt(previous),
            None => built.load_state(),
        }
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
            .map(|doc| Spec::compile_with(doc, config.response_schemas))
            .transpose()?
            .map(Arc::new);
        Self::build(config, compiled, doc_opt, persist_path)
    }

    /// Construct a [`SiteApi`] directly from an OpenAPI JSON [`Value`].
    pub fn from_doc(config: ApiConfig, mut doc: Value) -> anyhow::Result<Self> {
        for ep in &config.endpoints {
            merge_custom_endpoint(&mut doc, ep)?;
        }
        let compiled = Arc::new(Spec::compile_with(&doc, config.response_schemas)?);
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
        if let Some(limits) = &config.resources
            && let Some(quota) = &limits.rate_limit
        {
            quota.check().context("api.resources.rate_limit")?;
        }
        config.responses.check_config().context("api.responses")?;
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
            state_path: None,
            saved: Mutex::new([0; 32]),
            bola,
            sensitive,
            graphql,
            grpc,
            sources: [0; 32],
        })
    }

    fn compile(&self, doc: &Value) -> anyhow::Result<Spec> {
        Spec::compile_with(doc, self.config.response_schemas)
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
        let compiled = Arc::new(self.compile(&doc)?);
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
        let compiled = Arc::new(self.compile(&next_doc)?);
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
        let compiled = Arc::new(self.compile(&next_doc)?);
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
    /// The longest array its JSON body may hold (`resources`).
    pub max_array_items: Option<usize>,
}

impl ApiOperation {
    /// The value that selects the rules of this operation's declared field
    /// kinds in the WAF's body phase.
    pub(crate) fn kinds_value(&self) -> Option<(String, String)> {
        let key = &self.operation.kinds_key;
        (!key.is_empty()).then(|| (kinds::VALUE_NAME.to_string(), key.clone()))
    }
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
    use wafi_common::json;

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
        // No body declared: sending one is drift.
        let get = s.check("GET", "/v1/orders/1", "").unwrap();
        assert_eq!(get.check_body(None, b""), Ok(()));
        assert_eq!(get.check_body(None, b"anything").unwrap_err().status, 400);
    }

    /// A refusal quotes the refused value to its sender, and to the audit log
    /// unless the value is a secret's.
    #[test]
    fn audit_reasons_leave_out_secret_values() {
        let spec = json!({"openapi": "3.0.3", "paths": {"/login": {"post": {
            "parameters": [
                {"name": "token", "in": "query", "schema": {"type": "string", "maxLength": 3}},
                {"name": "page", "in": "query", "schema": {"type": "integer"}},
            ],
            "requestBody": {"content": {"application/json": {"schema": {"type": "object",
                "properties": {
                    "password": {"type": "string", "minLength": 20},
                    "name": {"type": "string", "maxLength": 3},
                },
                "not": {"required": ["client_secret"]},
            }}}},
        }}}});
        let spec = Spec::compile(&spec).unwrap();
        let op = spec.find_operation("POST", "/login").unwrap();
        let claims = Default::default();
        let param = |query: &str| {
            spec.check_request(&ContractRequest {
                method: "POST",
                path: "/login",
                query,
                headers: &[],
                principal_id: None,
                principal_scopes: &[],
                principal_auth: None,
                claims: &claims,
                require_verified_principal: false,
                verified_client_cert: false,
            })
            .unwrap_err()
        };
        let token = param("token=hunter2");
        assert!(token.reason.contains("hunter2"), "{}", token.reason);
        assert!(
            !token.audit_reason().contains("hunter2"),
            "{}",
            token.audit_reason()
        );
        assert!(param("page=seven").audit_reason().contains("seven"));

        for (body, secret) in [
            (&br#"{"password":"hunter2","name":"abcdef"}"#[..], "hunter2"),
            (br#"{"client_secret":"hunter2","name":"abcdef"}"#, "hunter2"),
        ] {
            let found = op.evaluate_body_contract(Some("application/json"), body, &[], &[]);
            let d = found
                .iter()
                .find(|d| d.kind == DeviationKind::ParamValidation)
                .unwrap();
            assert!(d.reason.contains(secret), "{}", d.reason);
            assert!(!d.audit_reason().contains(secret), "{}", d.audit_reason());
            assert!(d.audit_reason().contains("abcdef"), "{}", d.audit_reason());
        }

        // Names of `[security.redact]` count too.
        let redact: crate::security::audit::RedactConfig =
            wafi_common::json::from_str(r#"{"names": ["page", "name"]}"#).unwrap();
        let redactor = redact.compile().unwrap().unwrap();
        let page = param("page=seven");
        assert!(!page.audit_reason_with(&redactor).contains("seven"));
        for (body, secret) in [
            (&br#"{"password":"hunter2","name":"abcdef"}"#[..], "hunter2"),
            (br#"{"name":"abcdef"}"#, "abcdef"),
        ] {
            let found = op.evaluate_body_contract(Some("application/json"), body, &[], &[]);
            let d = found
                .iter()
                .find(|d| d.kind == DeviationKind::ParamValidation)
                .unwrap();
            let shown = d.audit_reason_with(&redactor);
            assert!(
                !shown.contains(secret) && !shown.contains("abcdef"),
                "{shown}"
            );
            assert!(shown.contains("name"), "{shown}");
        }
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
