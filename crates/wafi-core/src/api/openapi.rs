//! Compiling an OpenAPI 3.x document into a [`Spec`], and editing the document.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, bail};
use wafi_common::json;
use wafi_common::json::Value;

use super::bola::{fold_id_name, id_name_after};
use super::config::CustomEndpointSpec;
use super::contract::{
    ArrayMeta, ArrayStyle, AuthContract, ClaimBinding, METHODS, ObjectSlot, Operation,
    ParamLocation, ParamSpec, PathTrie, ScalarType, SecurityRequirement, SecuritySchemeKind, Spec,
};
use super::kinds::{body_fields, finish as finish_kinds, query_param};
use super::selector::MAX_ACTIONS;
use super::{BolaEndpointRule, Mode, Selector, SelectorIn};

/// The schema compilers of one contract: requests', and responses' when they
/// are checked.
struct Schemas<'a> {
    requests: crate::json_schema::Document<'a>,
    responses: Option<crate::json_schema::Document<'a>>,
}

/// Keys whose value is data, not a schema, unless the object holding them is a
/// map of names.
const DATA_KEYS: [&str; 5] = ["enum", "const", "default", "example", "examples"];
const NAME_MAPS: [&str; 10] = [
    "properties",
    "patternProperties",
    "definitions",
    "$defs",
    "schemas",
    "parameters",
    "responses",
    "requestBodies",
    "content",
    "paths",
];

/// `doc` with the OpenAPI meaning of its schemas written as JSON Schema: in
/// 3.0, `nullable: true` admits `null`; and a property marked `flag`
/// (`readOnly` in requests, `writeOnly` in responses) is not `required` in
/// that direction.
fn normalized(doc: &Value, flag: &str) -> Value {
    let openapi30 = doc["openapi"]
        .as_str()
        .is_some_and(|v| v.starts_with("3.0"));
    let mut out = doc.clone();
    normalize(doc, &mut out, flag, openapi30, &BTreeSet::new(), false);
    out
}

/// The names of `schema`'s properties marked `flag`, through `allOf`.
fn flagged_names(
    doc: &Value,
    schema: &Value,
    flag: &str,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= 8 {
        return;
    }
    let schema = resolve(doc, schema);
    for (name, property) in schema["properties"].as_object().into_iter().flatten() {
        if resolve(doc, property)[flag].as_bool() == Some(true) {
            out.insert(name.clone());
        }
    }
    for sub in schema["allOf"].as_array().into_iter().flatten() {
        flagged_names(doc, sub, flag, out, depth + 1);
    }
}

fn normalize(
    doc: &Value,
    value: &mut Value,
    flag: &str,
    openapi30: bool,
    inherited: &BTreeSet<String>,
    names: bool,
) {
    if let Value::Array(items) = value {
        for item in items {
            normalize(doc, item, flag, openapi30, &BTreeSet::new(), false);
        }
        return;
    }
    let mut flagged = inherited.clone();
    if value.get("required").is_some_and(Value::is_array) || value.get("allOf").is_some() {
        flagged_names(doc, value, flag, &mut flagged, 0);
    }
    let Value::Object(map) = value else {
        return;
    };
    if !names {
        if !flagged.is_empty()
            && let Some(Value::Array(required)) = map.get_mut("required")
        {
            required.retain(|r| !r.as_str().is_some_and(|r| flagged.contains(r)));
        }
        if openapi30
            && map.get("nullable").and_then(Value::as_bool) == Some(true)
            && let Some(Value::String(t)) = map.get("type")
        {
            let types = Value::Array(vec![Value::String(t.clone()), "null".into()]);
            map.insert("type".into(), types);
            if let Some(Value::Array(allowed)) = map.get_mut("enum")
                && !allowed.contains(&Value::Null)
            {
                allowed.push(Value::Null);
            }
        }
    }
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        if !names && DATA_KEYS.contains(&key.as_str()) {
            continue;
        }
        let Some(child) = map.get_mut(&key) else {
            continue;
        };
        if key == "allOf" && !names {
            for item in child.as_array_mut().into_iter().flatten() {
                normalize(doc, item, flag, openapi30, &flagged, false);
            }
        } else {
            let child_names = !names && NAME_MAPS.contains(&key.as_str());
            normalize(doc, child, flag, openapi30, &BTreeSet::new(), child_names);
        }
    }
}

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

/// The media type and schema of a response's JSON content.
fn json_schema_of(response: &Value) -> Option<(&String, &Value)> {
    let content = response["content"].as_object()?;
    let mut found = None;
    for (media, value) in content {
        let (essence, _) = super::selector::media(media);
        if essence == "application/json" || (found.is_none() && essence.ends_with("+json")) {
            found = Some((media, &value["schema"]));
        }
    }
    found.filter(|(_, schema)| !schema.is_null())
}

/// One compiled operation and what `Schemas::finish` still has to attach.
struct PendingOp {
    op: Operation,
    body_root: Option<crate::json_schema::Root>,
    form_roots: Vec<(&'static str, crate::json_schema::Root, super::form::Shape)>,
    response_roots: Vec<(
        String,
        crate::json_schema::Root,
        super::response_schema::Shape,
    )>,
    param_roots: Vec<(ParamLocation, usize, crate::json_schema::Root)>,
    requires_names: Vec<String>,
}

struct PendingSelector {
    location: SelectorIn,
    name: String,
    operations: BTreeMap<String, PendingOp>,
    default: Option<PendingOp>,
}

impl PendingSelector {
    /// Whether the action is named in the body.
    fn reads_body(&self) -> bool {
        !matches!(self.location, SelectorIn::Query | SelectorIn::Header)
    }

    fn query_param(&self) -> Option<String> {
        matches!(self.location, SelectorIn::Query | SelectorIn::QueryOrForm)
            .then(|| self.name.clone())
    }
}

struct PendingEndpoint {
    op: PendingOp,
    selector: Option<PendingSelector>,
}

/// The fields a selector's operation may set; the rest it takes from the
/// endpoint.
const ACTION_KEYS: [&str; 12] = [
    "security",
    "parameters",
    "requestBody",
    "responses",
    "deprecated",
    "x-wafi-requires",
    "x-wafi-rate-limit",
    "x-wafi-max-page-size",
    "x-wafi-max-array-items",
    "summary",
    "description",
    "operationId",
];

/// One path and method being compiled.
struct Endpoint<'a> {
    doc: &'a Value,
    root_auth: &'a AuthContract,
    method: &'a str,
    template: &'a str,
    full: &'a str,
    ordered_path_names: &'a [(String, usize)],
    shared_params: &'a [(&'a Value, String)],
    id: u16,
}

impl<'a> Endpoint<'a> {
    /// Compile the operation `layers` describe: the endpoint's object and,
    /// for a selector's operation, its own over it (the last one that has a
    /// field wins; parameters add up).
    fn compile(
        &self,
        schemas: &mut Schemas<'_>,
        layers: &[(&'a Value, String)],
    ) -> anyhow::Result<PendingOp> {
        static NULL: Value = Value::Null;
        let Endpoint {
            doc,
            method,
            template,
            full,
            ordered_path_names,
            ..
        } = *self;
        let field = |key: &str| -> (&'a Value, String) {
            layers
                .iter()
                .rev()
                .find_map(|(layer, at)| layer.get(key).map(|v| (v, format!("{at}/{}", token(key)))))
                .unwrap_or((&NULL, String::new()))
        };
        let auth = parse_security_requirements(field("security").0)
            .unwrap_or_else(|| self.root_auth.clone());
        let deprecated = field("deprecated").0.as_bool().unwrap_or(false);

        let op_params = layers.iter().flat_map(|(layer, at)| {
            layer["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
                .map(move |(idx, p)| resolve_at(doc, p, format!("{at}/parameters/{idx}")))
        });

        let mut path_params: Vec<ParamSpec> = Vec::new();
        let mut query_params: Vec<ParamSpec> = Vec::new();
        // By name, the operation's own over the path's.
        let mut query_kinds = BTreeMap::new();
        let mut header_params: Vec<ParamSpec> = Vec::new();
        let mut cookie_params: Vec<ParamSpec> = Vec::new();
        let mut param_roots: Vec<(ParamLocation, usize, crate::json_schema::Root)> = Vec::new();

        for (p, p_at) in self.shared_params.iter().cloned().chain(op_params) {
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
            if loc == ParamLocation::Query {
                let declared = query_param(&name, p, schema_val.unwrap_or(&Value::Null), |v| {
                    resolve(doc, v)
                })
                .with_context(|| format!("{method} {template} param {name}"))?;
                query_kinds.insert(name.clone(), declared);
            }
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
                None => loc == ParamLocation::Path || is_uuid_format || claim_bind.is_some(),
            };

            let root = if let Some(sat) = schema_at
                && raw_type != Some("object")
            {
                Some(
                    schemas
                        .requests
                        .add(&sat)
                        .map_err(|e| anyhow::anyhow!("{method} {template} param {name}: {e:#}"))?,
                )
            } else {
                None
            };

            let spec = ParamSpec {
                name: name.clone(),
                location: loc,
                required: loc == ParamLocation::Path || p["required"].as_bool().unwrap_or(false),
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
        for (pname, _) in ordered_path_names {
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
        for (pname, seg_idx) in ordered_path_names {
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
        let (body_raw, body_from) = field("requestBody");
        let (body_val, body_at) = resolve_at(doc, body_raw, body_from);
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
                        .requests
                        .add(&at)
                        .map_err(|e| anyhow::anyhow!("{method} {template}: {e:#}"))?,
                )
            }
            _ => None,
        };

        // Form bodies: a schema per declared media type, their `readOnly`
        // properties with the JSON body's.
        let mut form_roots = Vec::new();
        for (key, content) in body_val["content"].as_object().into_iter().flatten() {
            let (essence, _) = super::selector::media(key);
            let Some(media) = super::form::form_media(&essence) else {
                continue;
            };
            let schema = &content["schema"];
            if schema.is_null() {
                continue;
            }
            // Its own list: each schema has its own cap.
            let mut flagged = Vec::new();
            collect_flagged_paths(doc, schema, "readOnly", &mut Vec::new(), &mut flagged, 0);
            read_only_paths.append(&mut flagged);
            let root = schemas
                .requests
                .add(&format!("{body_at}/content/{}/schema", token(key)))
                .map_err(|e| anyhow::anyhow!("{method} {template}: {e:#}"))?;
            let shape = super::form::shape(schema, &content["encoding"], &|v| resolve(doc, v));
            form_roots.push((media, root, shape));
        }
        read_only_paths.sort();
        read_only_paths.dedup();

        // Response contract (status codes, Content-Types, writeOnly BOPLA, Provenance fields).
        let mut response_statuses = BTreeSet::new();
        let mut response_content_types = BTreeSet::new();
        let mut write_only_paths = Vec::new();
        let mut response_roots = Vec::new();
        let (resps_raw, resps_at) = field("responses");
        if let Some(resps) = resps_raw.as_object() {
            for (code, raw_resp) in resps {
                response_statuses.insert(code.to_ascii_uppercase());
                let (r, r_at) = resolve_at(doc, raw_resp, format!("{resps_at}/{}", token(code)));
                if let Some(responses) = &mut schemas.responses
                    && let Some((media, schema)) = json_schema_of(r)
                {
                    let root = responses
                        .add(&format!("{r_at}/content/{}/schema", token(media)))
                        .map_err(|e| {
                            anyhow::anyhow!("{method} {template} response {code}: {e:#}")
                        })?;
                    let shape = super::response_schema::Shape::new(schema, |v| resolve(doc, v));
                    response_roots.push((code.to_ascii_uppercase(), root, shape));
                }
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

        let requires_names: Vec<String> = field("x-wafi-requires")
            .0
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        let bola_override = parse_bola_override(layers[0].0, method, full);
        let limits = super::resources::ResourceLimits::from_operation(|name| field(name).0)
            .with_context(|| format!("{method} {template}"))?;

        let mut kinds: Vec<_> = query_kinds.into_values().flatten().collect();
        if let Some(ref media_key) = json_media_key {
            let schema = &body_val["content"][media_key]["schema"];
            kinds.extend(
                body_fields(schema, |v| resolve(doc, v))
                    .with_context(|| format!("{method} {template}"))?,
            );
        }
        let (kinds, kinds_key) =
            finish_kinds(kinds).with_context(|| format!("{method} {template}"))?;

        let op = Operation {
            id: self.id,
            method: method.to_ascii_uppercase(),
            template: full.to_string(),
            deprecated,
            auth,
            path_params,
            query_params,
            header_params,
            cookie_params,
            object_slots,
            body: None,
            forms: Vec::new(),
            body_declared: !body_raw.is_null(),
            body_required: body_val["required"].as_bool().unwrap_or(false),
            body_content_types,
            read_only_paths,
            response_statuses,
            response_content_types,
            response_schemas: Vec::new(),
            write_only_paths,
            // The whole contract's, filled once every slot is known.
            response_id_fields: Vec::new(),
            kinds,
            kinds_key,
            requires_ops: Vec::new(),
            bola_override,
            limits,
            selector: None,
            action: None,
            selector_param: None,
            batch: false,
        };
        Ok(PendingOp {
            op,
            body_root,
            form_roots,
            response_roots,
            param_roots,
            requires_names,
        })
    }

    /// Compile `x-wafi-selector` over the endpoint's object `base`.
    fn compile_selector(
        &self,
        schemas: &mut Schemas<'_>,
        base: (&'a Value, String),
        (selector, at): (&'a Value, String),
    ) -> anyhow::Result<PendingSelector> {
        let what = format!("{} {}: x-wafi-selector", self.method, self.template);
        let Some(fields) = selector.as_object() else {
            bail!("{what} must be an object");
        };
        if let Some(key) = fields
            .keys()
            .find(|k| !matches!(k.as_str(), "in" | "name" | "operations" | "default"))
        {
            bail!("{what}: unknown field {key:?}");
        }
        let (location, name) = parse_selector_location(&what, selector)?;
        let mut entry = |value: &'a Value, at: String, label: &str| -> anyhow::Result<PendingOp> {
            let Some(fields) = value.as_object() else {
                bail!("{what}: operation {label:?} must be an object");
            };
            if let Some(key) = fields.keys().find(|k| !ACTION_KEYS.contains(&k.as_str())) {
                bail!("{what}: operation {label:?}: {key:?} is not supported per action");
            }
            if value.get("security").is_some_and(|s| !s.is_array()) {
                bail!("{what}: operation {label:?}: security must be a list");
            }
            let layers = [base.clone(), (value, at)];
            self.compile(schemas, &layers)
        };
        let Some(map) = selector["operations"].as_object().filter(|m| !m.is_empty()) else {
            bail!("{what}: operations must name at least one action");
        };
        if map.len() > MAX_ACTIONS {
            bail!("{what}: more than {MAX_ACTIONS} actions");
        }
        let mut operations = BTreeMap::new();
        let mut folded = BTreeSet::new();
        for (value, raw) in map {
            if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                bail!("{what}: action {value:?} is not a usable value");
            }
            if !folded.insert(value.to_ascii_lowercase()) {
                bail!("{what}: action {value:?} differs from another only by case");
            }
            let (raw, at) = resolve_at(self.doc, raw, format!("{at}/operations/{}", token(value)));
            let mut op = entry(raw, at, value)?;
            op.op.action = Some(value.clone());
            operations.insert(value.clone(), op);
        }
        let default = match selector.get("default") {
            Some(raw) => {
                let (raw, at) = resolve_at(self.doc, raw, format!("{at}/default"));
                Some(entry(raw, at, "default")?)
            }
            None => None,
        };
        let mut compiled = PendingSelector {
            location,
            name,
            operations,
            default,
        };
        let param = compiled.query_param();
        let batch = matches!(compiled.location, SelectorIn::Json(_));
        let reads_body = compiled.reads_body();
        for op in compiled
            .operations
            .values_mut()
            .chain(compiled.default.as_mut())
        {
            op.op.selector_param.clone_from(&param);
            op.op.batch = batch;
            op.op.body_declared |= reads_body;
        }
        Ok(compiled)
    }
}

/// `in` and `name` of a selector.
fn parse_selector_location(what: &str, selector: &Value) -> anyhow::Result<(SelectorIn, String)> {
    let name = selector["name"].as_str().unwrap_or("");
    let plain = !name.is_empty()
        && name.len() <= 128
        && !name.chars().any(|c| c.is_control() || c.is_whitespace());
    let location = match selector["in"].as_str() {
        Some("query") => SelectorIn::Query,
        Some("form") => SelectorIn::Form,
        Some("query-or-form") => SelectorIn::QueryOrForm,
        Some("header") => SelectorIn::Header,
        Some("json") => {
            let tokens: Vec<String> = name
                .strip_prefix('/')
                .filter(|_| plain)
                .map(|p| {
                    p.split('/')
                        .map(|t| t.replace("~1", "/").replace("~0", "~"))
                        .collect()
                })
                .unwrap_or_default();
            if tokens.is_empty() || tokens.len() > 8 {
                bail!("{what}: `in: json` needs a JSON pointer as name, such as /method");
            }
            return Ok((SelectorIn::Json(tokens), String::new()));
        }
        Some(in_ @ ("xml-rpc" | "soap")) => {
            if selector.get("name").is_some() {
                bail!("{what}: `in: {in_}` takes no name");
            }
            let location = if in_ == "soap" {
                SelectorIn::Soap
            } else {
                SelectorIn::XmlRpc
            };
            return Ok((location, String::new()));
        }
        _ => bail!("{what}: in must be query, form, query-or-form, header, json, xml-rpc or soap"),
    };
    if !plain {
        bail!("{what}: a name without white space is needed");
    }
    Ok((location, name.to_string()))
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
        Self::compile_with(doc, false)
    }

    /// [`Self::compile`], with the response schemas compiled too when
    /// `response_schemas` (`api.response_schemas`).
    pub fn compile_with(doc: &Value, response_schemas: bool) -> anyhow::Result<Self> {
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
        let request_doc = normalized(doc, "readOnly");
        let response_doc = response_schemas.then(|| normalized(doc, "writeOnly"));
        let mut schemas = Schemas {
            requests: crate::json_schema::Document::new(&request_doc)?,
            responses: response_doc
                .as_ref()
                .map(crate::json_schema::Document::new)
                .transpose()?,
        };

        let mut pending: Vec<PendingEndpoint> = Vec::new();
        let mut next_id: u16 = 0;

        for (template, item) in paths {
            if !template.starts_with('/') {
                bail!("path {template:?} must start with /");
            }
            let (item, item_at) = resolve_at(doc, item, format!("/paths/{}", token(template)));
            if item.get("x-wafi-selector").is_some() {
                bail!("{template}: x-wafi-selector belongs on an operation, not the path");
            }
            let full = format!("{base}{template}");

            // Record `{param}` segment indices from the full path template.
            let mut ordered_path_names: Vec<(String, usize)> = Vec::new();
            for (idx, seg) in full.trim_end_matches('/').split('/').skip(1).enumerate() {
                if let Some(pname) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                    && !pname.is_empty()
                {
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
                if next_id == u16::MAX {
                    bail!("OpenAPI contract exceeds maximum {} operations", u16::MAX);
                }
                let endpoint = Endpoint {
                    doc,
                    root_auth: &root_auth,
                    method,
                    template,
                    full: &full,
                    ordered_path_names: &ordered_path_names,
                    shared_params: &shared_params,
                    id: next_id,
                };
                next_id += 1;
                let own = vec![(op_val, op_at.clone())];
                let mut op = endpoint.compile(&mut schemas, &own)?;
                let selector = match op_val.get("x-wafi-selector") {
                    Some(sel) => Some(endpoint.compile_selector(
                        &mut schemas,
                        (op_val, op_at.clone()),
                        (sel, format!("{op_at}/x-wafi-selector")),
                    )?),
                    None => None,
                };
                // The endpoint's own parameters stay declared on a selector's
                // operations; a query selector adds its parameter.
                if let Some(sel) = &selector {
                    op.op.selector_param = sel.query_param();
                    op.op.body_declared |= sel.reads_body();
                }
                pending.push(PendingEndpoint { op, selector });
            }
        }

        let validator_fn = schemas.requests.finish();
        let response_validator_fn = schemas.responses.map(crate::json_schema::Document::finish);

        // Resolve `x-wafi-requires: ["POST /v1/cart", ...]` to operation IDs.
        let mut id_lookup: BTreeMap<(String, String), u16> = BTreeMap::new();
        for p in &pending {
            id_lookup.insert(
                (p.op.op.method.clone(), p.op.op.template.clone()),
                p.op.op.id,
            );
        }
        let id_fields = response_id_fields(&pending);
        let finish = |mut item: PendingOp| -> Operation {
            item.op.response_id_fields.clone_from(&id_fields);
            item.op.body = item.body_root.map(&validator_fn);
            item.op.forms = item
                .form_roots
                .into_iter()
                .map(|(media, root, shape)| super::form::FormBody {
                    media,
                    validator: validator_fn(root),
                    shape,
                })
                .collect();
            if let Some(validator_fn) = &response_validator_fn {
                item.op.response_schemas = item
                    .response_roots
                    .into_iter()
                    .map(
                        |(status, root, shape)| super::response_schema::ResponseSchema {
                            status,
                            validator: validator_fn(root),
                            shape,
                        },
                    )
                    .collect();
            }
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
            item.op
        };

        let mut trie = PathTrie::new();
        let mut operations: Vec<Arc<Operation>> = Vec::with_capacity(pending.len());
        for endpoint in pending {
            let mut op = finish(endpoint.op);
            if let Some(sel) = endpoint.selector {
                op.selector = Some(Arc::new(Selector {
                    location: sel.location,
                    name: sel.name,
                    operations: sel
                        .operations
                        .into_iter()
                        .map(|(value, p)| (value, Arc::new(finish(p))))
                        .collect(),
                    default: sel.default.map(|p| Arc::new(finish(p))),
                }));
            }
            let arc = Arc::new(op);
            trie.insert(&arc.template, arc.clone());
            operations.push(arc);
        }

        let prerequisites = operations
            .iter()
            .flat_map(|op| {
                let actions = op
                    .selector
                    .iter()
                    .flat_map(|sel| sel.operations.values().chain(sel.default.as_ref()));
                std::iter::once(op).chain(actions)
            })
            .flat_map(|op| op.requires_ops.iter().copied())
            .collect();

        Ok(Self {
            trie,
            operations,
            security_schemes,
            prerequisites,
        })
    }
}

/// The response fields that hand a client object IDs (provenance): every
/// object slot's name in the contract and `id`. Any operation may issue
/// them, a listing as much as the object itself.
fn response_id_fields(pending: &[PendingEndpoint]) -> Vec<String> {
    let ops = pending.iter().flat_map(|p| {
        let actions = p.selector.iter().flat_map(|sel| {
            sel.operations
                .values()
                .chain(sel.default.as_ref())
                .map(|p| &p.op)
        });
        std::iter::once(&p.op.op).chain(actions)
    });
    let mut names = BTreeSet::new();
    for op in ops {
        let segments: Vec<&str> = op.template.split('/').skip(1).collect();
        for slot in &op.object_slots {
            let name = fold_id_name(&slot.name);
            if name == "id"
                && let Some(before) = slot.path_index.and_then(|i| i.checked_sub(1))
                && let Some(typed) = segments.get(before).and_then(|s| id_name_after(s))
            {
                names.insert(typed);
            }
            names.insert(name);
        }
    }
    if !names.is_empty() {
        names.insert("id".to_string());
    }
    names.into_iter().collect()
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

pub(super) fn empty_openapi_doc(title: &str) -> Value {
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

pub(super) fn normalize_path_for_doc(doc: &Value, raw_path: &str) -> String {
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

pub(super) fn merge_custom_endpoint(
    doc: &mut Value,
    ep: &CustomEndpointSpec,
) -> anyhow::Result<()> {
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
