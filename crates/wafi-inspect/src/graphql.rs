//! Pure-Rust, zero-dependency, explicit-stack GraphQL lexer, AST analyzer,
//! and anti-DoS / contract protector (Issue #151).
//!
//! Designed for untrusted edge traffic under a 2 MiB thread stack:
//! - Strictly iterative tokenization and parsing (zero call-stack recursion).
//! - Hard token, byte, depth, complexity, alias, field, directive, batch, and
//!   fragment-expansion budgets — all fail closed.
//! - Fragment-spread cycle detection (`fragment A on T { ...B } fragment B on T { ...A }`)
//!   and DAG-bomb expansion budget.
//! - Introspection blocking (`__schema`, `__type`, optional `__typename`) even
//!   when aliased or buried inside fragments.
//! - Optional persisted-query SHA-256 allowlist (`allow_persisted_only`).
//! - Projects operation name, string literal arguments (`GQL_ARG:<field>.<arg>`),
//!   and JSON `variables` (`GQL_VAR:<path>`) as named values for `wafi-semantic`
//!   and `wafi-inspect::Ir`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use wafi_common::json::Value;

/// Policy and resource limits for GraphQL inspection.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GraphQlConfig {
    /// Maximum HTTP body bytes accepted for GraphQL parsing (default 256 KiB).
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    /// Maximum lexer tokens per query document (default 8,192).
    #[serde(default = "default_max_tokens")]
    pub max_tokens: usize,
    /// Maximum SelectionSet nesting depth after fragment expansion (default 10).
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    /// Maximum estimated query complexity budget (default 500).
    #[serde(default = "default_max_complexity")]
    pub max_complexity: u64,
    /// Maximum aliased fields across expanded selections (default 32).
    #[serde(default = "default_max_aliases")]
    pub max_aliases: usize,
    /// Maximum total fields across expanded selections (default 256).
    #[serde(default = "default_max_fields")]
    pub max_fields: usize,
    /// Maximum directives (`@skip`, `@include`, …) per document (default 32).
    #[serde(default = "default_max_directives")]
    pub max_directives: usize,
    /// Maximum operations in a JSON batch array `[{...}, ...]` (default 10; set
    /// `1` to disable batching).
    #[serde(default = "default_max_batch_size")]
    pub max_batch_size: usize,
    /// Maximum fragment spread expansions (stops exponential fragment DAG bombs).
    #[serde(default = "default_max_fragment_expansions")]
    pub max_fragment_expansions: usize,
    /// Block introspection fields (`__schema`, `__type`, and `__typename`
    /// unless `allow_typename = true`; default `true`).
    #[serde(default = "default_true")]
    pub block_introspection: bool,
    /// Permit `__typename` when `block_introspection = true` (default `true`
    /// for Apollo / Relay client compatibility).
    #[serde(default = "default_true")]
    pub allow_typename: bool,
    /// Permit `mutation` operations (default `true`).
    #[serde(default = "default_true")]
    pub allow_mutations: bool,
    /// Permit `subscription` operations (default `true`).
    #[serde(default = "default_true")]
    pub allow_subscriptions: bool,
    /// Reject any query whose SHA-256 hash (or APQ `persistedQuery.sha256Hash`)
    /// is not in `persisted_hashes` (default `false`).
    #[serde(default)]
    pub allow_persisted_only: bool,
    /// Lowercase hex SHA-256 hashes allowed when `allow_persisted_only = true`.
    #[serde(default)]
    pub persisted_hashes: BTreeSet<String>,
    /// Explicit field names denied anywhere in a query (case-sensitive).
    #[serde(default)]
    pub deny_fields: BTreeSet<String>,
}

impl Default for GraphQlConfig {
    fn default() -> Self {
        Self {
            max_bytes: default_max_bytes(),
            max_tokens: default_max_tokens(),
            max_depth: default_max_depth(),
            max_complexity: default_max_complexity(),
            max_aliases: default_max_aliases(),
            max_fields: default_max_fields(),
            max_directives: default_max_directives(),
            max_batch_size: default_max_batch_size(),
            max_fragment_expansions: default_max_fragment_expansions(),
            block_introspection: true,
            allow_typename: true,
            allow_mutations: true,
            allow_subscriptions: true,
            allow_persisted_only: false,
            persisted_hashes: BTreeSet::new(),
            deny_fields: BTreeSet::new(),
        }
    }
}

fn default_max_bytes() -> usize {
    256 * 1024
}
fn default_max_tokens() -> usize {
    8_192
}
fn default_max_depth() -> usize {
    10
}
fn default_max_complexity() -> u64 {
    500
}
fn default_max_aliases() -> usize {
    32
}
fn default_max_fields() -> usize {
    256
}
fn default_max_directives() -> usize {
    32
}
fn default_max_batch_size() -> usize {
    10
}
fn default_max_fragment_expansions() -> usize {
    1_024
}
fn default_true() -> bool {
    true
}

/// Violation category emitted by GraphQL inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphQlViolationKind {
    OversizedBody,
    MalformedPayload,
    SyntaxError,
    BatchLimitExceeded,
    TokenBudgetExceeded,
    DepthExceeded,
    ComplexityExceeded,
    TooManyAliases,
    TooManyFields,
    TooManyDirectives,
    CircularFragment,
    FragmentExpansionExceeded,
    IntrospectionBlocked,
    OperationKindDenied,
    FieldDenied,
    UnregisteredPersistedQuery,
}

impl GraphQlViolationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OversizedBody => "graphql.oversized_body",
            Self::MalformedPayload => "graphql.malformed_payload",
            Self::SyntaxError => "graphql.syntax_error",
            Self::BatchLimitExceeded => "graphql.batch_limit_exceeded",
            Self::TokenBudgetExceeded => "graphql.token_budget_exceeded",
            Self::DepthExceeded => "graphql.depth_exceeded",
            Self::ComplexityExceeded => "graphql.complexity_exceeded",
            Self::TooManyAliases => "graphql.too_many_aliases",
            Self::TooManyFields => "graphql.too_many_fields",
            Self::TooManyDirectives => "graphql.too_many_directives",
            Self::CircularFragment => "graphql.circular_fragment",
            Self::FragmentExpansionExceeded => "graphql.fragment_expansion_exceeded",
            Self::IntrospectionBlocked => "graphql.introspection_blocked",
            Self::OperationKindDenied => "graphql.operation_kind_denied",
            Self::FieldDenied => "graphql.field_denied",
            Self::UnregisteredPersistedQuery => "graphql.unregistered_persisted_query",
        }
    }

    pub fn http_status(self) -> u16 {
        match self {
            Self::OversizedBody => 413,
            Self::MalformedPayload | Self::SyntaxError => 400,
            _ => 403,
        }
    }
}

/// Structured GraphQL policy violation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GraphQlViolation {
    pub kind: GraphQlViolationKind,
    pub message: String,
    pub operation: Option<String>,
}

/// Extracted named parameter/variable value projected for `wafi-semantic` / `Ir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphQlValue {
    /// Named projection: `GQL_OP`, `GQL_ARG:<field>.<arg>`, or `GQL_VAR:<path>`.
    pub name: String,
    pub value: String,
}

/// Summary metrics and projected values from a clean GraphQL HTTP request.
#[derive(Clone, Debug)]
pub struct GraphQlReport {
    pub batch_size: usize,
    pub operations: Vec<String>,
    pub max_depth: usize,
    pub max_complexity: u64,
    pub total_aliases: usize,
    pub total_fields: usize,
    pub total_directives: usize,
    pub values: Vec<GraphQlValue>,
}

const MAX_GQL_VALUES: usize = 1_024;
const MAX_GQL_BATCH_VALUES: usize = 2_048;
const MAX_GQL_VAR_DEPTH: usize = 12;

/// How many bytes of names and values a request of `input` bytes may
/// project: names repeat their parents' keys (and an argument's name its
/// field's), so a long key or field name over many children would
/// otherwise amplify, as JSON argument names did (security-findings.md T4).
/// Past it the request is refused (fail closed).
pub fn value_budget(input: usize) -> usize {
    input.saturating_mul(8).max(64 * 1024)
}

/// Take `cost` bytes from `room`, or refuse.
fn spend(room: &mut usize, cost: usize, operation: Option<&str>) -> Result<(), GraphQlViolation> {
    match room.checked_sub(cost) {
        Some(left) => {
            *room = left;
            Ok(())
        }
        None => Err(GraphQlViolation {
            kind: GraphQlViolationKind::TooManyFields,
            message: "GraphQL extracted names and values exceed the byte budget".to_string(),
            operation: operation.map(str::to_string),
        }),
    }
}

fn parse_unique_json_slice(
    bytes: &[u8],
    operation: Option<String>,
) -> Result<Value, GraphQlViolation> {
    wafi_common::json::from_slice_unique(bytes).map_err(|e| GraphQlViolation {
        kind: GraphQlViolationKind::MalformedPayload,
        message: format!("invalid GraphQL JSON payload: {e}"),
        operation,
    })
}

fn parse_unique_json_str(text: &str, operation: Option<String>) -> Result<Value, GraphQlViolation> {
    wafi_common::json::from_str_unique(text).map_err(|e| GraphQlViolation {
        kind: GraphQlViolationKind::MalformedPayload,
        message: format!("invalid GraphQL JSON value: {e}"),
        operation,
    })
}

#[derive(Default)]
struct QueryStringParams {
    query: Option<String>,
    operation_name: Option<String>,
    variables: Option<Value>,
    apq_hash: Option<String>,
    seen_any: bool,
}

fn parse_query_string_params(query_string: &str) -> Result<QueryStringParams, GraphQlViolation> {
    let mut out = QueryStringParams::default();
    let mut seen_query = false;
    let mut seen_op = false;
    let mut seen_vars = false;
    let mut seen_ext = false;

    for (k, v) in wafi_common::percent::parse_form(query_string.as_bytes()) {
        if k.eq_ignore_ascii_case("query") {
            if k != "query" {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: format!("ambiguous GraphQL parameter casing {k:?}"),
                    operation: out.operation_name,
                });
            }
            if seen_query {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: "duplicate GraphQL `query` parameter".into(),
                    operation: out.operation_name,
                });
            }
            seen_query = true;
            out.seen_any = true;
            out.query = Some(v);
        } else if k.eq_ignore_ascii_case("operationName") {
            if k != "operationName" {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: format!("ambiguous GraphQL parameter casing {k:?}"),
                    operation: out.operation_name,
                });
            }
            if seen_op {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: "duplicate GraphQL `operationName` parameter".into(),
                    operation: out.operation_name,
                });
            }
            seen_op = true;
            out.seen_any = true;
            if !v.is_empty() {
                out.operation_name = Some(v);
            }
        } else if k.eq_ignore_ascii_case("variables") {
            if k != "variables" {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: format!("ambiguous GraphQL parameter casing {k:?}"),
                    operation: out.operation_name,
                });
            }
            if seen_vars {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: "duplicate GraphQL `variables` parameter".into(),
                    operation: out.operation_name,
                });
            }
            seen_vars = true;
            out.seen_any = true;
            if !v.is_empty() {
                let parsed = parse_unique_json_str(&v, out.operation_name.clone())?;
                match parsed {
                    Value::Object(_) => out.variables = Some(parsed),
                    Value::Null => {}
                    _ => {
                        return Err(GraphQlViolation {
                            kind: GraphQlViolationKind::MalformedPayload,
                            message: "GraphQL `variables` must be a JSON object".into(),
                            operation: out.operation_name,
                        });
                    }
                }
            }
        } else if k.eq_ignore_ascii_case("extensions") {
            if k != "extensions" {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: format!("ambiguous GraphQL parameter casing {k:?}"),
                    operation: out.operation_name,
                });
            }
            if seen_ext {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: "duplicate GraphQL `extensions` parameter".into(),
                    operation: out.operation_name,
                });
            }
            seen_ext = true;
            out.seen_any = true;
            if !v.is_empty() {
                let ext = parse_unique_json_str(&v, out.operation_name.clone())?;
                if !ext.is_object() && !ext.is_null() {
                    return Err(GraphQlViolation {
                        kind: GraphQlViolationKind::MalformedPayload,
                        message: "GraphQL `extensions` must be a JSON object".into(),
                        operation: out.operation_name,
                    });
                }
                out.apq_hash = extract_apq_hash(&ext);
            }
        }
    }
    Ok(out)
}

/// Inspect an HTTP GraphQL request (`POST` JSON / batch JSON / `application/graphql` /
/// form-urlencoded, or `GET` query parameters `?query=...&variables=...&operationName=...`).
pub fn inspect_http_request(
    method: &str,
    query_string: &str,
    content_type: Option<&str>,
    body: &[u8],
    cfg: &GraphQlConfig,
) -> Result<GraphQlReport, GraphQlViolation> {
    if body.len() > cfg.max_bytes || query_string.len() > cfg.max_bytes {
        return Err(GraphQlViolation {
            kind: GraphQlViolationKind::OversizedBody,
            message: format!("GraphQL payload exceeds {} bytes", cfg.max_bytes),
            operation: None,
        });
    }

    let qs = parse_query_string_params(query_string)?;
    let mut entries: Vec<RequestEntry> = Vec::new();
    if method.eq_ignore_ascii_case("GET") {
        if !body.is_empty() {
            return Err(GraphQlViolation {
                kind: GraphQlViolationKind::MalformedPayload,
                message: "GraphQL GET request must not contain a request body".into(),
                operation: qs.operation_name,
            });
        }
        entries.push(RequestEntry {
            query: qs.query,
            operation_name: qs.operation_name,
            variables: qs.variables,
            apq_hash: qs.apq_hash,
        });
    } else {
        let ct = content_type
            .map(|c| c.split(';').next().unwrap_or(c).trim().to_ascii_lowercase())
            .unwrap_or_default();
        if ct == "application/graphql" {
            if qs.query.is_some() {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message:
                        "conflicting GraphQL `query` parameter in query string and application/graphql body"
                            .into(),
                    operation: qs.operation_name,
                });
            }
            let text = std::str::from_utf8(body).map_err(|_| GraphQlViolation {
                kind: GraphQlViolationKind::MalformedPayload,
                message: "GraphQL body is not valid UTF-8".into(),
                operation: qs.operation_name.clone(),
            })?;
            entries.push(RequestEntry {
                query: Some(text.to_string()),
                operation_name: qs.operation_name,
                variables: qs.variables,
                apq_hash: qs.apq_hash,
            });
        } else if ct == "application/x-www-form-urlencoded" {
            if qs.seen_any {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: "conflicting GraphQL parameters in query string and form body".into(),
                    operation: qs.operation_name,
                });
            }
            let form_text = std::str::from_utf8(body).map_err(|_| GraphQlViolation {
                kind: GraphQlViolationKind::MalformedPayload,
                message: "GraphQL form body is not valid UTF-8".into(),
                operation: None,
            })?;
            let form = parse_query_string_params(form_text)?;
            entries.push(RequestEntry {
                query: form.query,
                operation_name: form.operation_name,
                variables: form.variables,
                apq_hash: form.apq_hash,
            });
        } else if body.is_empty() && qs.seen_any {
            entries.push(RequestEntry {
                query: qs.query,
                operation_name: qs.operation_name,
                variables: qs.variables,
                apq_hash: qs.apq_hash,
            });
        } else {
            if qs.seen_any {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: "conflicting GraphQL parameters in both query string and JSON body"
                        .into(),
                    operation: qs.operation_name,
                });
            }
            let val = parse_unique_json_slice(body, None)?;
            match val {
                Value::Object(obj) => entries.push(parse_json_entry(&obj)?),
                Value::Array(arr) => {
                    if arr.is_empty() {
                        return Err(GraphQlViolation {
                            kind: GraphQlViolationKind::MalformedPayload,
                            message: "empty GraphQL batch array".into(),
                            operation: None,
                        });
                    }
                    if arr.len() > cfg.max_batch_size {
                        return Err(GraphQlViolation {
                            kind: GraphQlViolationKind::BatchLimitExceeded,
                            message: format!(
                                "GraphQL batch size {} exceeds limit {}",
                                arr.len(),
                                cfg.max_batch_size
                            ),
                            operation: None,
                        });
                    }
                    for item in arr {
                        let Some(obj) = item.as_object() else {
                            return Err(GraphQlViolation {
                                kind: GraphQlViolationKind::MalformedPayload,
                                message: "GraphQL batch entry must be a JSON object".into(),
                                operation: None,
                            });
                        };
                        entries.push(parse_json_entry(obj)?);
                    }
                }
                _ => {
                    return Err(GraphQlViolation {
                        kind: GraphQlViolationKind::MalformedPayload,
                        message: "GraphQL JSON body must be an object or batch array".into(),
                        operation: None,
                    });
                }
            }
        }
    }

    let mut report = GraphQlReport {
        batch_size: entries.len(),
        operations: Vec::new(),
        max_depth: 0,
        max_complexity: 0,
        total_aliases: 0,
        total_fields: 0,
        total_directives: 0,
        values: Vec::new(),
    };

    let mut room = value_budget(body.len().saturating_add(query_string.len()));
    for entry in entries {
        if let Some(op_name) = &entry.operation_name {
            report.operations.push(op_name.clone());
            spend(&mut room, "GQL_OP".len() + op_name.len(), Some(op_name))?;
            report.values.push(GraphQlValue {
                name: "GQL_OP".to_string(),
                value: op_name.clone(),
            });
        }
        if let Some(vars) = &entry.variables {
            let mut var_count = 0usize;
            flatten_variables(
                vars,
                "GQL_VAR",
                0,
                (&mut var_count, &mut room),
                &mut report.values,
                entry.operation_name.as_deref(),
            )?;
        }

        // Persisted query check (`allow_persisted_only`).
        if cfg.allow_persisted_only {
            let hash_ok = match (&entry.apq_hash, &entry.query) {
                (Some(h), Some(q)) => {
                    let computed = sha256_hex(q.as_bytes());
                    h.eq_ignore_ascii_case(&computed) && cfg.persisted_hashes.contains(&computed)
                }
                (Some(h), None) => cfg.persisted_hashes.contains(&h.to_ascii_lowercase()),
                (None, Some(q)) => cfg.persisted_hashes.contains(&sha256_hex(q.as_bytes())),
                (None, None) => false,
            };
            if !hash_ok {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::UnregisteredPersistedQuery,
                    message: "GraphQL query is not in the persisted query allowlist".into(),
                    operation: entry.operation_name,
                });
            }
        }

        let Some(query_str) = entry.query else {
            // APQ hash-only request allowed when persisted hash matched above.
            if entry.apq_hash.is_some() {
                continue;
            }
            return Err(GraphQlViolation {
                kind: GraphQlViolationKind::MalformedPayload,
                message: "missing GraphQL `query` field".into(),
                operation: entry.operation_name,
            });
        };

        let doc_rep = inspect_document(
            &query_str,
            entry.operation_name.as_deref(),
            entry.variables.as_ref(),
            cfg,
        )?;
        for op in doc_rep.operations {
            if !report.operations.contains(&op) {
                report.operations.push(op);
            }
        }
        report.max_depth = report.max_depth.max(doc_rep.max_depth);
        report.max_complexity = report.max_complexity.saturating_add(doc_rep.max_complexity);
        report.total_aliases = report.total_aliases.saturating_add(doc_rep.total_aliases);
        report.total_fields = report.total_fields.saturating_add(doc_rep.total_fields);
        report.total_directives = report
            .total_directives
            .saturating_add(doc_rep.total_directives);
        if report.values.len().saturating_add(doc_rep.values.len()) > MAX_GQL_BATCH_VALUES {
            return Err(GraphQlViolation {
                kind: GraphQlViolationKind::TooManyFields,
                message: format!(
                    "GraphQL extracted value count exceeds limit {MAX_GQL_BATCH_VALUES}"
                ),
                operation: report.operations.first().cloned(),
            });
        }
        let cost = doc_rep
            .values
            .iter()
            .map(|v| v.name.len() + v.value.len())
            .sum();
        spend(
            &mut room,
            cost,
            report.operations.first().map(String::as_str),
        )?;
        report.values.extend(doc_rep.values);
    }

    if report.max_complexity > cfg.max_complexity {
        return Err(GraphQlViolation {
            kind: GraphQlViolationKind::ComplexityExceeded,
            message: format!(
                "GraphQL batch complexity {} exceeds limit {}",
                report.max_complexity, cfg.max_complexity
            ),
            operation: report.operations.first().cloned(),
        });
    }
    if report.total_aliases > cfg.max_aliases {
        return Err(GraphQlViolation {
            kind: GraphQlViolationKind::TooManyAliases,
            message: format!(
                "GraphQL batch aliases {} exceed limit {}",
                report.total_aliases, cfg.max_aliases
            ),
            operation: report.operations.first().cloned(),
        });
    }
    if report.total_fields > cfg.max_fields {
        return Err(GraphQlViolation {
            kind: GraphQlViolationKind::TooManyFields,
            message: format!(
                "GraphQL batch fields {} exceed limit {}",
                report.total_fields, cfg.max_fields
            ),
            operation: report.operations.first().cloned(),
        });
    }
    if report.total_directives > cfg.max_directives {
        return Err(GraphQlViolation {
            kind: GraphQlViolationKind::TooManyDirectives,
            message: format!(
                "GraphQL batch directives {} exceed limit {}",
                report.total_directives, cfg.max_directives
            ),
            operation: report.operations.first().cloned(),
        });
    }

    Ok(report)
}

struct RequestEntry {
    query: Option<String>,
    operation_name: Option<String>,
    variables: Option<Value>,
    apq_hash: Option<String>,
}

fn extract_apq_hash(ext: &Value) -> Option<String> {
    ext.get("persistedQuery")?
        .get("sha256Hash")?
        .as_str()
        .map(str::to_string)
}

fn parse_json_entry(obj: &wafi_common::json::Map) -> Result<RequestEntry, GraphQlViolation> {
    // Reject case-colliding GraphQL envelope keys (e.g. `Query`, `Variables`)
    // that case-insensitive backend deserializers accept while canonical
    // lookup ignores.
    for key in obj.keys() {
        for canonical in ["query", "operationName", "variables", "extensions"] {
            if key.eq_ignore_ascii_case(canonical) && key != canonical {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::MalformedPayload,
                    message: format!("ambiguous GraphQL JSON key casing {key:?}"),
                    operation: None,
                });
            }
        }
    }

    let query = match obj.get("query") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Null) | None => None,
        Some(_) => {
            return Err(GraphQlViolation {
                kind: GraphQlViolationKind::MalformedPayload,
                message: "GraphQL `query` must be a string".into(),
                operation: None,
            });
        }
    };
    let operation_name = match obj.get("operationName") {
        Some(Value::String(s)) => (!s.is_empty()).then(|| s.clone()),
        Some(Value::Null) | None => None,
        Some(_) => {
            return Err(GraphQlViolation {
                kind: GraphQlViolationKind::MalformedPayload,
                message: "GraphQL `operationName` must be a string".into(),
                operation: None,
            });
        }
    };
    let variables = match obj.get("variables") {
        Some(Value::Object(_)) => obj.get("variables").cloned(),
        Some(Value::String(s)) if !s.is_empty() => {
            let parsed = parse_unique_json_str(s, operation_name.clone())?;
            match parsed {
                Value::Object(_) => Some(parsed),
                Value::Null => None,
                _ => {
                    return Err(GraphQlViolation {
                        kind: GraphQlViolationKind::MalformedPayload,
                        message: "GraphQL `variables` JSON string must decode to an object".into(),
                        operation: operation_name,
                    });
                }
            }
        }
        Some(Value::String(_)) | Some(Value::Null) | None => None,
        Some(_) => {
            return Err(GraphQlViolation {
                kind: GraphQlViolationKind::MalformedPayload,
                message: "GraphQL `variables` must be a JSON object".into(),
                operation: operation_name,
            });
        }
    };
    let apq_hash = match obj.get("extensions") {
        Some(ext @ Value::Object(_)) => extract_apq_hash(ext),
        Some(Value::Null) | None => None,
        Some(_) => {
            return Err(GraphQlViolation {
                kind: GraphQlViolationKind::MalformedPayload,
                message: "GraphQL `extensions` must be a JSON object".into(),
                operation: operation_name,
            });
        }
    };
    Ok(RequestEntry {
        query,
        operation_name,
        variables,
        apq_hash,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    wafi_common::hex::encode(wafi_common::sha256::Sha256::digest(bytes))
}

fn flatten_variables(
    val: &Value,
    prefix: &str,
    depth: usize,
    (count, room): (&mut usize, &mut usize),
    out: &mut Vec<GraphQlValue>,
    operation: Option<&str>,
) -> Result<(), GraphQlViolation> {
    if depth >= MAX_GQL_VAR_DEPTH {
        return Err(GraphQlViolation {
            kind: GraphQlViolationKind::DepthExceeded,
            message: format!("GraphQL variables nesting depth exceeds limit {MAX_GQL_VAR_DEPTH}"),
            operation: operation.map(str::to_string),
        });
    }
    match val {
        Value::String(s) if !s.is_empty() => {
            *count += 1;
            if *count > MAX_GQL_VALUES || out.len() >= MAX_GQL_BATCH_VALUES {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::TooManyFields,
                    message: format!(
                        "GraphQL variable string count exceeds limit {MAX_GQL_VALUES}"
                    ),
                    operation: operation.map(str::to_string),
                });
            }
            spend(room, prefix.len() + s.len(), operation)?;
            out.push(GraphQlValue {
                name: prefix.to_string(),
                value: s.clone(),
            });
        }
        Value::Object(map) => {
            for (k, v) in map {
                let next = format!("{prefix}:{k}");
                flatten_variables(v, &next, depth + 1, (count, room), out, operation)?;
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                let next = format!("{prefix}[{i}]");
                flatten_variables(item, &next, depth + 1, (count, room), out, operation)?;
            }
        }
        _ => {}
    }
    Ok(())
}

// ---- Lexer ----

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Name(String),
    Int(i64),
    Float,
    Str(String),
    Spread, // `...`
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    At,
    Dollar,
    Bang,
    Equals,
    Amp,
    Pipe,
}

fn lex(input: &str, max_tokens: usize) -> Result<Vec<Tok>, GraphQlViolation> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::with_capacity(64);
    while i < bytes.len() {
        if out.len() >= max_tokens {
            return Err(GraphQlViolation {
                kind: GraphQlViolationKind::TokenBudgetExceeded,
                message: format!("GraphQL document exceeds {max_tokens} tokens"),
                operation: None,
            });
        }
        let b = bytes[i];
        // Ignored whitespace, commas, UTF-8 BOM.
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',') {
            i += 1;
            continue;
        }
        if b == 0xef && bytes.get(i..i + 3) == Some(&[0xef, 0xbb, 0xbf]) {
            i += 3;
            continue;
        }
        // Comment `# ... \n`
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        match b {
            b'{' => {
                out.push(Tok::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(Tok::RBrace);
                i += 1;
            }
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'[' => {
                out.push(Tok::LBracket);
                i += 1;
            }
            b']' => {
                out.push(Tok::RBracket);
                i += 1;
            }
            b':' => {
                out.push(Tok::Colon);
                i += 1;
            }
            b'@' => {
                out.push(Tok::At);
                i += 1;
            }
            b'$' => {
                out.push(Tok::Dollar);
                i += 1;
            }
            b'!' => {
                out.push(Tok::Bang);
                i += 1;
            }
            b'=' => {
                out.push(Tok::Equals);
                i += 1;
            }
            b'&' => {
                out.push(Tok::Amp);
                i += 1;
            }
            b'|' => {
                out.push(Tok::Pipe);
                i += 1;
            }
            b'.' => {
                if bytes.get(i..i + 3) == Some(b"...") {
                    out.push(Tok::Spread);
                    i += 3;
                } else {
                    return Err(syntax_err("unexpected '.' in GraphQL document"));
                }
            }
            b'"' => {
                if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                    // Block string `"""..."""`
                    i += 3;
                    let start = i;
                    let mut closed = false;
                    while i < bytes.len() {
                        if bytes.get(i..i + 4) == Some(b"\\\"\"\"") {
                            i += 4;
                            continue;
                        }
                        if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                            let s = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                            out.push(Tok::Str(s));
                            i += 3;
                            closed = true;
                            break;
                        }
                        i += 1;
                    }
                    if !closed {
                        return Err(syntax_err("unterminated GraphQL block string"));
                    }
                } else {
                    i += 1;
                    let mut s = String::new();
                    let mut closed = false;
                    while i < bytes.len() {
                        let c = bytes[i];
                        if c == b'"' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        if c == b'\n' || c == b'\r' {
                            return Err(syntax_err("unterminated GraphQL string literal"));
                        }
                        if c == b'\\' {
                            i += 1;
                            if i >= bytes.len() {
                                return Err(syntax_err("unterminated escape in GraphQL string"));
                            }
                            match bytes[i] {
                                b'"' => {
                                    s.push('"');
                                    i += 1;
                                }
                                b'\\' => {
                                    s.push('\\');
                                    i += 1;
                                }
                                b'/' => {
                                    s.push('/');
                                    i += 1;
                                }
                                b'b' => {
                                    s.push('\u{0008}');
                                    i += 1;
                                }
                                b'f' => {
                                    s.push('\u{000c}');
                                    i += 1;
                                }
                                b'n' => {
                                    s.push('\n');
                                    i += 1;
                                }
                                b'r' => {
                                    s.push('\r');
                                    i += 1;
                                }
                                b't' => {
                                    s.push('\t');
                                    i += 1;
                                }
                                b'u' => {
                                    i += 1;
                                    if let Some(hex) = bytes
                                        .get(i..i + 4)
                                        .and_then(|h| std::str::from_utf8(h).ok())
                                        && let Ok(cp) = u32::from_str_radix(hex, 16)
                                        && let Some(ch) = char::from_u32(cp)
                                    {
                                        s.push(ch);
                                        i += 4;
                                    } else {
                                        return Err(syntax_err(
                                            "invalid \\u escape in GraphQL string",
                                        ));
                                    }
                                }
                                _ => return Err(syntax_err("invalid escape in GraphQL string")),
                            }
                        } else {
                            // Copy valid UTF-8 char.
                            let rest = &input[i..];
                            let ch = rest.chars().next().ok_or_else(|| syntax_err("bad UTF-8"))?;
                            s.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    if !closed {
                        return Err(syntax_err("unterminated GraphQL string literal"));
                    }
                    out.push(Tok::Str(s));
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                if bytes[i] == b'-' {
                    i += 1;
                }
                if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                    return Err(syntax_err("invalid number in GraphQL document"));
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let mut is_float = false;
                if i < bytes.len() && bytes[i] == b'.' {
                    is_float = true;
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
                    is_float = true;
                    i += 1;
                    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
                        i += 1;
                    }
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if is_float {
                    out.push(Tok::Float);
                } else {
                    let n = input[start..i].parse::<i64>().unwrap_or(i64::MAX);
                    out.push(Tok::Int(n));
                }
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                out.push(Tok::Name(input[start..i].to_string()));
            }
            _ => {
                return Err(syntax_err("unexpected character in GraphQL document"));
            }
        }
    }
    Ok(out)
}

fn syntax_err(msg: impl Into<String>) -> GraphQlViolation {
    GraphQlViolation {
        kind: GraphQlViolationKind::SyntaxError,
        message: msg.into(),
        operation: None,
    }
}

// ---- Explicit-Stack Flat-Arena AST ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpKind {
    Query,
    Mutation,
    Subscription,
}

#[derive(Debug)]
struct FieldNode {
    name: String,
    aliased: bool,
    list_multiplier: u64,
    list_multiplier_vars: Vec<String>,
    children: Option<usize>, // SelectionSet index
}

#[derive(Debug)]
enum SelectionItem {
    Field(FieldNode),
    FragmentSpread(String),
    InlineFragment(usize), // SelectionSet index
}

#[derive(Debug)]
struct OperationDef {
    kind: OpKind,
    name: Option<String>,
    var_defaults: BTreeMap<String, u64>,
    root_set: usize,
}

enum ArgInt {
    None,
    Literal(u64),
    Var(String),
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
    sets: Vec<Vec<SelectionItem>>,
    operations: Vec<OperationDef>,
    fragments: BTreeMap<String, usize>,
    directives_seen: usize,
    values: Vec<GraphQlValue>,
    /// Bytes of names and values still to project ([`value_budget`]).
    room: usize,
    max_directives: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Tok> {
        let t = self.toks.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn expect_name(&mut self) -> Result<String, GraphQlViolation> {
        match self.next() {
            Some(Tok::Name(s)) => Ok(s.clone()),
            _ => Err(syntax_err("expected GraphQL identifier")),
        }
    }

    fn push_value(&mut self, name: String, value: String) -> Result<(), GraphQlViolation> {
        if value.is_empty() {
            return Ok(());
        }
        if self.values.len() >= MAX_GQL_VALUES {
            return Err(GraphQlViolation {
                kind: GraphQlViolationKind::TooManyFields,
                message: format!("GraphQL string argument count exceeds limit {MAX_GQL_VALUES}"),
                operation: None,
            });
        }
        spend(&mut self.room, name.len() + value.len(), None)?;
        self.values.push(GraphQlValue { name, value });
        Ok(())
    }

    /// Skip an arbitrary balanced value (`[...]` / `{...}` / literal / `$var`)
    /// iteratively (zero recursion), collecting full string literals into
    /// `values` and returning an integer literal or `$var` reference for
    /// complexity sizing.
    fn parse_arg_value(&mut self, arg_path: &str) -> Result<ArgInt, GraphQlViolation> {
        match self.next() {
            Some(Tok::Int(n)) => Ok(if *n > 0 {
                ArgInt::Literal(*n as u64)
            } else {
                ArgInt::None
            }),
            Some(Tok::Float) | Some(Tok::Name(_)) => Ok(ArgInt::None),
            Some(Tok::Str(s)) => {
                self.push_value(arg_path.to_string(), s.clone())?;
                Ok(ArgInt::None)
            }
            Some(Tok::Dollar) => {
                let vname = self.expect_name()?;
                Ok(ArgInt::Var(vname))
            }
            Some(Tok::LBracket) => {
                self.skip_balanced(Tok::LBracket, Tok::RBracket, arg_path)?;
                Ok(ArgInt::None)
            }
            Some(Tok::LBrace) => {
                self.skip_balanced(Tok::LBrace, Tok::RBrace, arg_path)?;
                Ok(ArgInt::None)
            }
            _ => Err(syntax_err("expected GraphQL argument value")),
        }
    }

    fn skip_balanced(
        &mut self,
        open: Tok,
        close: Tok,
        arg_path: &str,
    ) -> Result<(), GraphQlViolation> {
        let mut stack: Vec<Tok> = vec![close];
        let _ = open;
        while let Some(expected_close) = stack.last() {
            if stack.len() > 64 {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::DepthExceeded,
                    message: "GraphQL input value nesting exceeds limit".into(),
                    operation: None,
                });
            }
            match self.next() {
                None => return Err(syntax_err("unterminated GraphQL list or input object")),
                Some(t) if t == expected_close => {
                    stack.pop();
                }
                Some(Tok::LBracket) => stack.push(Tok::RBracket),
                Some(Tok::LBrace) => stack.push(Tok::RBrace),
                Some(Tok::Str(s)) => {
                    self.push_value(arg_path.to_string(), s.clone())?;
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// Parse optional `(...)` arguments on a field or directive, returning any
    /// literal list-sizing multiplier and referenced `$var` names (`first`,
    /// `last`, `limit`, `take`, `count`, `pageSize`, `perPage`).
    fn parse_arguments(&mut self, owner: &str) -> Result<(u64, Vec<String>), GraphQlViolation> {
        if self.peek() != Some(&Tok::LParen) {
            return Ok((1, Vec::new()));
        }
        self.next(); // consume `(`
        let mut mult: u64 = 1;
        let mut mult_vars: Vec<String> = Vec::new();
        while self.peek() != Some(&Tok::RParen) {
            let arg_name = self.expect_name()?;
            if self.next() != Some(&Tok::Colon) {
                return Err(syntax_err("expected ':' after GraphQL argument name"));
            }
            let arg_path = format!("GQL_ARG:{owner}.{arg_name}");
            let is_sizing = matches!(
                arg_name.as_str(),
                "first" | "last" | "limit" | "take" | "count" | "pageSize" | "perPage"
            );
            match self.parse_arg_value(&arg_path)? {
                ArgInt::Literal(n) if is_sizing => {
                    mult = mult.max(n.min(10_000));
                }
                ArgInt::Var(vname) if is_sizing => {
                    mult_vars.push(vname);
                }
                _ => {}
            }
        }
        self.next(); // consume `)`
        Ok((mult, mult_vars))
    }

    /// Parse zero or more `@directive(...)` annotations.
    fn parse_directives(&mut self) -> Result<(), GraphQlViolation> {
        while self.peek() == Some(&Tok::At) {
            self.next();
            self.directives_seen += 1;
            if self.directives_seen > self.max_directives {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::TooManyDirectives,
                    message: format!("GraphQL directives exceed limit {}", self.max_directives),
                    operation: None,
                });
            }
            let dname = self.expect_name()?;
            let _ = self.parse_arguments(&format!("@{dname}"))?;
        }
        Ok(())
    }

    /// Parse a GraphQL type reference (`ID!`, `[String!]!`, etc.) iteratively.
    fn parse_type(&mut self) -> Result<(), GraphQlViolation> {
        let mut list_depth = 0usize;
        while self.peek() == Some(&Tok::LBracket) {
            self.next();
            list_depth += 1;
            if list_depth > 32 {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::DepthExceeded,
                    message: "GraphQL type nesting exceeds limit".into(),
                    operation: None,
                });
            }
        }
        let _ = self.expect_name()?;
        if self.peek() == Some(&Tok::Bang) {
            self.next();
        }
        while list_depth > 0 {
            if self.next() != Some(&Tok::RBracket) {
                return Err(syntax_err("expected ']' closing GraphQL list type"));
            }
            list_depth -= 1;
            if self.peek() == Some(&Tok::Bang) {
                self.next();
            }
        }
        Ok(())
    }

    /// Parse variable definitions `($id: ID! = "1" @dir, ...)` iteratively,
    /// extracting default string values (`GQL_VAR_DEFAULT:<name>`) and
    /// directive arguments for semantic inspection, and returning positive
    /// integer defaults for complexity sizing when `variables` omits `$var`.
    fn parse_variable_defs(&mut self) -> Result<BTreeMap<String, u64>, GraphQlViolation> {
        let mut int_defaults = BTreeMap::new();
        if self.peek() != Some(&Tok::LParen) {
            return Ok(int_defaults);
        }
        self.next(); // consume `(`
        while self.peek() != Some(&Tok::RParen) {
            if self.peek().is_none() {
                return Err(syntax_err("unterminated GraphQL variable definitions"));
            }
            if self.next() != Some(&Tok::Dollar) {
                return Err(syntax_err("expected '$' in GraphQL variable definition"));
            }
            let vname = self.expect_name()?;
            if self.next() != Some(&Tok::Colon) {
                return Err(syntax_err("expected ':' in GraphQL variable definition"));
            }
            self.parse_type()?;
            if self.peek() == Some(&Tok::Equals) {
                self.next(); // consume `=`
                let arg_path = format!("GQL_VAR_DEFAULT:{vname}");
                match self.parse_arg_value(&arg_path)? {
                    ArgInt::Literal(n) => {
                        int_defaults.insert(vname, n);
                    }
                    ArgInt::Var(_) => {
                        return Err(syntax_err(
                            "GraphQL variable default value cannot reference another variable",
                        ));
                    }
                    ArgInt::None => {}
                }
            }
            self.parse_directives()?;
        }
        self.next(); // consume `)`
        Ok(int_defaults)
    }

    /// Parse a `{ ... }` SelectionSet iteratively using an explicit frame stack
    /// (zero call-stack recursion even on 5,000 nested braces!).
    fn parse_selection_set(&mut self, max_parse_depth: usize) -> Result<usize, GraphQlViolation> {
        if self.next() != Some(&Tok::LBrace) {
            return Err(syntax_err("expected '{' starting GraphQL selection set"));
        }
        let root_id = self.sets.len();
        self.sets.push(Vec::new());
        let mut stack: Vec<usize> = vec![root_id];

        while let Some(&cur_set) = stack.last() {
            if self.peek() == Some(&Tok::RBrace) {
                self.next();
                stack.pop();
                continue;
            }
            if self.peek().is_none() {
                return Err(syntax_err("unterminated GraphQL selection set"));
            }

            if self.peek() == Some(&Tok::Spread) {
                self.next(); // consume `...`
                match self.peek() {
                    Some(Tok::Name(n)) if n != "on" => {
                        let frag_name = n.clone();
                        self.next();
                        self.parse_directives()?;
                        self.sets[cur_set].push(SelectionItem::FragmentSpread(frag_name));
                    }
                    _ => {
                        // Inline fragment `... on Type @dir { ... }` or `... @dir { ... }`
                        if matches!(self.peek(), Some(Tok::Name(n)) if n == "on") {
                            self.next();
                            let _ = self.expect_name()?;
                        }
                        self.parse_directives()?;
                        if self.next() != Some(&Tok::LBrace) {
                            return Err(syntax_err("expected '{' after inline fragment"));
                        }
                        if stack.len() >= max_parse_depth {
                            return Err(GraphQlViolation {
                                kind: GraphQlViolationKind::DepthExceeded,
                                message: format!(
                                    "GraphQL selection depth exceeds limit {max_parse_depth}"
                                ),
                                operation: None,
                            });
                        }
                        let child_id = self.sets.len();
                        self.sets.push(Vec::new());
                        self.sets[cur_set].push(SelectionItem::InlineFragment(child_id));
                        stack.push(child_id);
                    }
                }
                continue;
            }

            // Field: `[alias :] name [arguments] [directives] [selectionSet]`
            let first = self.expect_name()?;
            let (aliased, field_name) = if self.peek() == Some(&Tok::Colon) {
                self.next();
                (true, self.expect_name()?)
            } else {
                (false, first)
            };
            let (list_multiplier, list_multiplier_vars) = self.parse_arguments(&field_name)?;
            self.parse_directives()?;

            let children = if self.peek() == Some(&Tok::LBrace) {
                self.next();
                if stack.len() >= max_parse_depth {
                    return Err(GraphQlViolation {
                        kind: GraphQlViolationKind::DepthExceeded,
                        message: format!("GraphQL selection depth exceeds limit {max_parse_depth}"),
                        operation: None,
                    });
                }
                let child_id = self.sets.len();
                self.sets.push(Vec::new());
                Some(child_id)
            } else {
                None
            };

            self.sets[cur_set].push(SelectionItem::Field(FieldNode {
                name: field_name,
                aliased,
                list_multiplier,
                list_multiplier_vars,
                children,
            }));
            if let Some(child_id) = children {
                stack.push(child_id);
            }
        }

        Ok(root_id)
    }

    fn parse_document(&mut self, max_parse_depth: usize) -> Result<(), GraphQlViolation> {
        if self.toks.is_empty() {
            return Err(syntax_err("empty GraphQL document"));
        }
        while let Some(tok) = self.peek() {
            match tok {
                Tok::LBrace => {
                    let root = self.parse_selection_set(max_parse_depth)?;
                    self.operations.push(OperationDef {
                        kind: OpKind::Query,
                        name: None,
                        var_defaults: BTreeMap::new(),
                        root_set: root,
                    });
                }
                Tok::Name(kw) if matches!(kw.as_str(), "query" | "mutation" | "subscription") => {
                    let kind = match kw.as_str() {
                        "mutation" => OpKind::Mutation,
                        "subscription" => OpKind::Subscription,
                        _ => OpKind::Query,
                    };
                    self.next();
                    let name = if let Some(Tok::Name(n)) = self.peek() {
                        let s = n.clone();
                        self.next();
                        Some(s)
                    } else {
                        None
                    };
                    let var_defaults = self.parse_variable_defs()?;
                    self.parse_directives()?;
                    let root = self.parse_selection_set(max_parse_depth)?;
                    self.operations.push(OperationDef {
                        kind,
                        name,
                        var_defaults,
                        root_set: root,
                    });
                }
                Tok::Name(kw) if kw == "fragment" => {
                    self.next();
                    let fname = self.expect_name()?;
                    if !matches!(self.next(), Some(Tok::Name(on)) if on == "on") {
                        return Err(syntax_err("expected 'on' in GraphQL fragment definition"));
                    }
                    let _ = self.expect_name()?; // TypeCondition
                    self.parse_directives()?;
                    let set_id = self.parse_selection_set(max_parse_depth)?;
                    self.fragments.insert(fname, set_id);
                }
                _ => {
                    return Err(syntax_err("unexpected top-level token in GraphQL document"));
                }
            }
        }
        if self.operations.is_empty() {
            return Err(syntax_err(
                "GraphQL document contains no executable operation",
            ));
        }
        Ok(())
    }
}

/// Inspect a raw GraphQL document string against `cfg` (with optional
/// `operation_name` and `variables` JSON).
pub fn inspect_document(
    query: &str,
    operation_name: Option<&str>,
    variables: Option<&Value>,
    cfg: &GraphQlConfig,
) -> Result<GraphQlReport, GraphQlViolation> {
    if query.len() > cfg.max_bytes {
        return Err(GraphQlViolation {
            kind: GraphQlViolationKind::OversizedBody,
            message: format!("GraphQL query exceeds {} bytes", cfg.max_bytes),
            operation: operation_name.map(str::to_string),
        });
    }
    let toks = lex(query, cfg.max_tokens)?;
    // Allow slight extra parse depth before fragment expansion so valid
    // inline fragments don't trip prematurely; exact depth is enforced below.
    let parse_cap = cfg.max_depth.saturating_mul(2).max(32);
    let mut parser = Parser {
        toks: &toks,
        pos: 0,
        sets: Vec::new(),
        operations: Vec::new(),
        fragments: BTreeMap::new(),
        directives_seen: 0,
        values: Vec::new(),
        room: value_budget(query.len()),
        max_directives: cfg.max_directives,
    };
    parser.parse_document(parse_cap)?;

    let mut report = GraphQlReport {
        batch_size: 1,
        operations: Vec::new(),
        max_depth: 0,
        max_complexity: 0,
        total_aliases: 0,
        total_fields: 0,
        total_directives: parser.directives_seen,
        values: parser.values,
    };

    for op in &parser.operations {
        if let Some(wanted) = operation_name
            && op.name.as_deref() != Some(wanted)
            && parser.operations.len() > 1
        {
            continue;
        }
        if let Some(n) = &op.name {
            report.operations.push(n.clone());
        }
        match op.kind {
            OpKind::Mutation if !cfg.allow_mutations => {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::OperationKindDenied,
                    message: "GraphQL mutations are not permitted".into(),
                    operation: op.name.clone(),
                });
            }
            OpKind::Subscription if !cfg.allow_subscriptions => {
                return Err(GraphQlViolation {
                    kind: GraphQlViolationKind::OperationKindDenied,
                    message: "GraphQL subscriptions are not permitted".into(),
                    operation: op.name.clone(),
                });
            }
            _ => {}
        }

        // Iterative expansion + cycle detection + depth/complexity/alias/field/introspection checks.
        let mut active_frags: Vec<String> = Vec::new();
        let mut expansions = 0usize;
        let mut aliases = 0usize;
        let mut fields = 0usize;
        let mut complexity = 0u64;
        let mut op_max_depth = 0usize;

        enum Frame {
            Set {
                set_id: usize,
                idx: usize,
                depth: usize,
                mult: u64,
            },
            PopFragment,
        }
        let mut stack: Vec<Frame> = vec![Frame::Set {
            set_id: op.root_set,
            idx: 0,
            depth: 0,
            mult: 1,
        }];

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::PopFragment => {
                    active_frags.pop();
                }
                Frame::Set {
                    set_id,
                    idx,
                    depth,
                    mult,
                } => {
                    let Some(item) = parser.sets.get(set_id).and_then(|s| s.get(idx)) else {
                        continue;
                    };
                    // Resume remaining siblings after processing this item.
                    stack.push(Frame::Set {
                        set_id,
                        idx: idx + 1,
                        depth,
                        mult,
                    });

                    match item {
                        SelectionItem::Field(f) => {
                            let next_depth = depth + 1;
                            if next_depth > cfg.max_depth {
                                return Err(GraphQlViolation {
                                    kind: GraphQlViolationKind::DepthExceeded,
                                    message: format!(
                                        "GraphQL query depth {next_depth} exceeds limit {}",
                                        cfg.max_depth
                                    ),
                                    operation: op.name.clone(),
                                });
                            }
                            op_max_depth = op_max_depth.max(next_depth);

                            // Introspection check (works through aliases & fragments).
                            if cfg.block_introspection && f.name.starts_with("__") {
                                let allowed = cfg.allow_typename && f.name == "__typename";
                                if !allowed {
                                    return Err(GraphQlViolation {
                                        kind: GraphQlViolationKind::IntrospectionBlocked,
                                        message: format!(
                                            "GraphQL introspection field {:?} is blocked",
                                            f.name
                                        ),
                                        operation: op.name.clone(),
                                    });
                                }
                            }
                            if cfg.deny_fields.contains(&f.name) {
                                return Err(GraphQlViolation {
                                    kind: GraphQlViolationKind::FieldDenied,
                                    message: format!("GraphQL field {:?} is denied", f.name),
                                    operation: op.name.clone(),
                                });
                            }

                            fields += 1;
                            if fields > cfg.max_fields {
                                return Err(GraphQlViolation {
                                    kind: GraphQlViolationKind::TooManyFields,
                                    message: format!(
                                        "GraphQL field count exceeds limit {}",
                                        cfg.max_fields
                                    ),
                                    operation: op.name.clone(),
                                });
                            }
                            if f.aliased {
                                aliases += 1;
                                if aliases > cfg.max_aliases {
                                    return Err(GraphQlViolation {
                                        kind: GraphQlViolationKind::TooManyAliases,
                                        message: format!(
                                            "GraphQL alias count exceeds limit {}",
                                            cfg.max_aliases
                                        ),
                                        operation: op.name.clone(),
                                    });
                                }
                            }

                            let mut resolved_mult = f.list_multiplier.max(1);
                            for vname in &f.list_multiplier_vars {
                                let from_vars = variables.and_then(|vars| vars.get(vname));
                                let n = match from_vars {
                                    Some(v) if !v.is_null() => v.as_u64().filter(|&x| x > 0),
                                    _ => op.var_defaults.get(vname).copied().filter(|&x| x > 0),
                                };
                                if let Some(n) = n {
                                    resolved_mult = resolved_mult.max(n.min(10_000));
                                }
                            }
                            let field_mult = mult.saturating_mul(resolved_mult);
                            complexity = complexity.saturating_add(field_mult);
                            if complexity > cfg.max_complexity {
                                return Err(GraphQlViolation {
                                    kind: GraphQlViolationKind::ComplexityExceeded,
                                    message: format!(
                                        "GraphQL query complexity {complexity} exceeds budget {}",
                                        cfg.max_complexity
                                    ),
                                    operation: op.name.clone(),
                                });
                            }

                            if let Some(child_set) = f.children {
                                stack.push(Frame::Set {
                                    set_id: child_set,
                                    idx: 0,
                                    depth: next_depth,
                                    mult: field_mult,
                                });
                            }
                        }
                        SelectionItem::InlineFragment(child_set) => {
                            stack.push(Frame::Set {
                                set_id: *child_set,
                                idx: 0,
                                depth,
                                mult,
                            });
                        }
                        SelectionItem::FragmentSpread(fname) => {
                            if active_frags.iter().any(|a| a == fname) {
                                return Err(GraphQlViolation {
                                    kind: GraphQlViolationKind::CircularFragment,
                                    message: format!("circular GraphQL fragment spread {fname:?}"),
                                    operation: op.name.clone(),
                                });
                            }
                            expansions += 1;
                            if expansions > cfg.max_fragment_expansions {
                                return Err(GraphQlViolation {
                                    kind: GraphQlViolationKind::FragmentExpansionExceeded,
                                    message: format!(
                                        "GraphQL fragment expansions exceed limit {}",
                                        cfg.max_fragment_expansions
                                    ),
                                    operation: op.name.clone(),
                                });
                            }
                            if let Some(&fset) = parser.fragments.get(fname) {
                                active_frags.push(fname.clone());
                                stack.push(Frame::PopFragment);
                                stack.push(Frame::Set {
                                    set_id: fset,
                                    idx: 0,
                                    depth,
                                    mult,
                                });
                            }
                        }
                    }
                }
            }
        }

        report.max_depth = report.max_depth.max(op_max_depth);
        report.max_complexity = report.max_complexity.max(complexity);
        report.total_aliases = report.total_aliases.saturating_add(aliases);
        report.total_fields = report.total_fields.saturating_add(fields);
    }

    Ok(report)
}
