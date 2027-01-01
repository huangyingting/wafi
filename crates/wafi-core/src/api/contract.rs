//! The compiled contract's types: deviations, parameters, operations,
//! authentication requirements and the path trie.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use wafi_common::json;
use wafi_common::json::Value;

use super::BolaEndpointRule;
use super::FieldKind;
use super::Selector;
use super::inventory::is_uuid;
use crate::security::audit::is_secret_name;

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
    /// A response that does not match its schema.
    ResponseSchemaViolation,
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
    /// A consumer over an operation's quota (`resources`).
    RateLimitExceeded,
    /// A larger page or array than the operation takes (`resources`).
    ResourceLimit,
    /// A response granting a credentialed cross-origin read it should not
    /// (`resources`).
    CorsMisconfiguration,
    /// A response without a header it must carry (`resources`).
    SecurityHeaders,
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
            Self::ResponseSchemaViolation => "response_schema_violation",
            Self::SequenceViolation => "sequence_violation",
            Self::AuthPostureRegression => "auth_posture_regression",
            Self::BolaAnomaly => "bola_anomaly",
            Self::UnsignedToken => "unsigned_token",
            Self::TrustedHeaderSpoofing => "trusted_header_spoofing",
            Self::AnonymousPrivilegeWrite => "anonymous_privilege_write",
            Self::RateLimitExceeded => "rate_limit_exceeded",
            Self::ResourceLimit => "resource_limit",
            Self::CorsMisconfiguration => "cors_misconfiguration",
            Self::SecurityHeaders => "security_headers",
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
        if self == Self::RateLimitExceeded {
            "too many requests"
        } else if self == Self::ResourceLimit {
            "request exceeds the API's limits"
        } else if self.is_contract_free() {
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
    /// Seconds a consumer over its quota waits (`Retry-After`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
    /// `reason` for the audit log, where `reason` quotes a secret's value.
    log_reason: Option<String>,
    /// The parts of `reason` that name what they quote, so that the
    /// operator's secret names apply too ([`Self::audit_reason_with`]).
    #[serde(skip)]
    quotes: Vec<Quote>,
}

/// One quoted value in a violation's reason.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Quote {
    /// The parameter's name, or the schema error's path.
    path: String,
    /// The message, where it starts with the object it refuses.
    object: Option<String>,
    plain: String,
    /// `plain` without the value.
    hidden: String,
}

impl Quote {
    fn secret(&self, extra: impl Fn(&str) -> bool, mentions: impl Fn(&str) -> bool) -> bool {
        self.path.split('/').any(|s| is_secret_name(s) || extra(s))
            || self
                .object
                .as_deref()
                .is_some_and(|o| is_secret_name(o) || mentions(o))
    }
}

impl ContractDeviation {
    pub fn new(kind: DeviationKind, status: u16, reason: impl Into<String>) -> Self {
        Self {
            kind,
            status,
            reason: reason.into(),
            signal: kind.signal(),
            retry_after: None,
            log_reason: None,
            quotes: Vec::new(),
        }
    }

    pub fn audit_reason(&self) -> &str {
        self.log_reason.as_deref().unwrap_or(&self.reason)
    }

    /// [`Self::audit_reason`], with the values named by `[security.redact]`
    /// left out too.
    pub(crate) fn audit_reason_with(
        &self,
        redactor: &crate::security::audit::Redactor,
    ) -> std::borrow::Cow<'_, str> {
        let named = |n: &str| redactor.named(n);
        let mentions = |t: &str| redactor.mentions(t);
        if !self
            .quotes
            .iter()
            .any(|q| q.path.split('/').any(named) || q.object.as_deref().is_some_and(mentions))
        {
            return self.audit_reason().into();
        }
        let parts = self.quotes.iter().map(|q| {
            if q.secret(named, mentions) {
                q.hidden.as_str()
            } else {
                q.plain.as_str()
            }
        });
        parts.collect::<Vec<_>>().join("; ").into()
    }

    /// A request body's schema violations.
    pub(super) fn invalid_body(errors: &[crate::json_schema::Error]) -> Self {
        let quotes: Vec<Quote> = errors
            .iter()
            .map(|e| Quote {
                path: e.path.to_string(),
                // A message starts with the value it refuses, a whole object
                // for some keywords.
                object: e
                    .message
                    .starts_with(['{', '['])
                    .then(|| e.message.to_string()),
                plain: format!("{}: {e}", e.path),
                hidden: format!("{}: does not match the schema (value redacted)", e.path),
            })
            .collect();
        let text = |log: bool| {
            let parts = quotes.iter().map(|q| {
                if log && q.secret(|_| false, |_| false) {
                    q.hidden.as_str()
                } else {
                    q.plain.as_str()
                }
            });
            parts.collect::<Vec<_>>().join("; ")
        };
        let mut d = Self::new(DeviationKind::ParamValidation, 400, text(false));
        d.log_reason = Some(text(true));
        d.quotes = quotes;
        d
    }

    pub fn into_violation(self) -> Violation {
        Violation {
            status: self.status,
            reason: self.reason,
        }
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
pub(super) enum ScalarType {
    String,
    Integer,
    Number,
    Boolean,
    Any,
}

/// OpenAPI 3.0 parameter serialization styles for `type: array` (#141).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ArrayStyle {
    Form,
    SpaceDelimited,
    PipeDelimited,
    Simple,
}

/// Compiled OpenAPI array parameter metadata (`style`, `explode`, item type).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ArrayMeta {
    pub(super) style: ArrayStyle,
    pub(super) explode: bool,
    pub(super) item_scalar: ScalarType,
    pub(super) item_is_uuid: bool,
}

pub(super) fn coerce_scalar(raw: &str, scalar: ScalarType) -> Value {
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
    pub(super) scalar: ScalarType,
    pub(super) is_uuid_format: bool,
    pub(super) array: Option<ArrayMeta>,
    pub(super) validator: Option<crate::json_schema::Validator>,
    pub object_slot: bool,
    pub pagination: bool,
    pub claim_bind: Option<ClaimBinding>,
}

impl ParamSpec {
    /// Whether repeated query occurrences (`?tag=a&tag=b`) are valid OpenAPI
    /// exploded array syntax rather than HPP parameter pollution.
    pub(super) fn allows_repeated_query(&self) -> bool {
        self.array
            .is_some_and(|a| a.explode && a.style == ArrayStyle::Form)
    }

    /// The refusal of a value of this parameter.
    pub(super) fn invalid(&self, reason: String) -> ContractDeviation {
        let mut d = ContractDeviation::new(DeviationKind::ParamValidation, 400, reason);
        let hidden = format!(
            "{} parameter {:?} does not match its schema (value redacted)",
            location_label(self.location),
            self.name
        );
        if is_secret_name(&self.name) {
            d.log_reason = Some(hidden.clone());
        }
        d.quotes = vec![Quote {
            path: self.name.clone(),
            object: None,
            plain: d.reason.clone(),
            hidden,
        }];
        d
    }

    /// Coerce one or more wire values (`raws`) according to the parameter's
    /// OpenAPI `schema`, `style`, and `explode`, and validate all JSON Schema
    /// constraints (`type`, `format: uuid`, `enum`, `minimum`/`maximum`,
    /// `minItems`/`maxItems`, `uniqueItems`, `pattern`).
    pub(super) fn validate_values(&self, raws: &[&str]) -> Result<(), String> {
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
    /// The schemas of the declared form media types.
    pub(super) forms: Vec<super::form::FormBody>,
    /// A `requestBody` is declared, or the selector reads the body.
    pub(super) body_declared: bool,
    pub body_required: bool,
    pub body_content_types: BTreeSet<String>,
    /// Property paths marked `readOnly: true` in the request body schemas,
    /// JSON and form (client writes trigger BOPLA Mass Assignment).
    pub read_only_paths: Vec<Vec<String>>,
    /// Declared OpenAPI response status codes (`"200"`, `"2XX"`, `"DEFAULT"`).
    pub response_statuses: BTreeSet<String>,
    pub response_content_types: BTreeSet<String>,
    /// The response schemas by status, when `api.response_schemas` is set.
    pub(super) response_schemas: Vec<super::response_schema::ResponseSchema>,
    /// JSON property paths marked `writeOnly: true` in response schemas
    /// (backend emission triggers BOPLA Excessive Data Exposure).
    pub write_only_paths: Vec<Vec<String>>,
    /// Field names eligible for Object Provenance Bloom extraction from JSON
    /// responses.
    pub response_id_fields: Vec<String>,
    /// Query parameters and body values whose semantic kind the contract
    /// declares, and the key the WAF's rules know them by.
    pub kinds: Vec<FieldKind>,
    pub(crate) kinds_key: String,
    /// Prerequisite operation IDs (`x-wafi-requires`) that must appear earlier
    /// in the session's sequence history.
    pub requires_ops: Vec<u16>,
    /// Optional per-endpoint BOLA threshold override (`x-wafi-bola`).
    pub bola_override: Option<BolaEndpointRule>,
    /// Its own quota and size limits (`x-wafi-rate-limit` and the like).
    pub limits: super::resources::ResourceLimits,
    /// `x-wafi-selector` on this endpoint: the request's operation is one of
    /// the selector's, never this one.
    pub selector: Option<Arc<Selector>>,
    /// The selector value this operation is for (`None` for an endpoint
    /// without a selector, and for its `default`).
    pub action: Option<String>,
    /// The selector's query parameter, declared by the selector itself.
    pub(super) selector_param: Option<String>,
    /// Whether a top-level JSON array is a batch of this operation's calls.
    pub(super) batch: bool,
}

impl Operation {
    /// Whether the operation takes a request body at all: one sent to an
    /// operation that declares none is schema drift.
    pub fn takes_body(&self) -> bool {
        self.body_declared
    }

    /// `METHOD template`, with the action where there is one.
    pub(super) fn label(&self) -> String {
        match &self.action {
            Some(action) => format!("{} {} (action {action:?})", self.method, self.template),
            None => format!("{} {}", self.method, self.template),
        }
    }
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
    /// The connection presented a client certificate the edge verified
    /// (`mutualTLS`).
    pub verified_client_cert: bool,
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

pub(super) struct PathTrie {
    nodes: Vec<TrieNode>,
}

impl PathTrie {
    pub(super) fn new() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
        }
    }

    pub(super) fn insert(&mut self, full_template: &str, op: Arc<Operation>) {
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
    pub(super) fn lookup<'a>(&self, path: &'a str) -> Option<(&[Arc<Operation>], Vec<&'a str>)> {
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

impl Spec {
    /// The fields whose kind the contract declares, per operation.
    pub(crate) fn declared_kinds(&self) -> Value {
        self.every_operation()
            .filter(|op| !op.kinds.is_empty())
            .map(|op| {
                let fields: Vec<Value> = op
                    .kinds
                    .iter()
                    .map(|f| json!({"field": f.field, "kind": f.kind.as_str()}))
                    .collect();
                json!({
                    "method": op.method,
                    "path": op.template,
                    "action": op.action,
                    "fields": fields,
                })
            })
            .collect::<Vec<_>>()
            .into()
    }

    /// Every operation, a dispatcher's actions included.
    pub(crate) fn every_operation(&self) -> impl Iterator<Item = &Operation> {
        self.operations.iter().flat_map(|op| {
            let actions = op
                .selector
                .iter()
                .flat_map(|s| s.operations.values().chain(s.default.as_ref()));
            std::iter::once(op).chain(actions).map(Arc::as_ref)
        })
    }
}

/// The site's compiled `ApiContract`.
pub struct Spec {
    pub(super) trie: PathTrie,
    pub(super) operations: Vec<Arc<Operation>>,
    pub(super) security_schemes: BTreeMap<String, SecuritySchemeKind>,
    /// The operations some other operation requires.
    pub(super) prerequisites: BTreeSet<u16>,
}

pub(super) const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];
