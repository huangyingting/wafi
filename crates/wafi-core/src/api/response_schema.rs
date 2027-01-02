//! Response bodies held to the schema the contract declares for their status
//! (`api.response_schemas`): mistyped and missing fields by the schema
//! validator, and properties no schema declares (the usual form of excessive
//! data exposure), which JSON Schema itself allows. A finding names paths and
//! types, never a value of the response.

use std::collections::{BTreeMap, HashMap};

use wafi_common::json::Value;
use wafi_http_types::{HeaderMap, header};

use super::contract::{ContractDeviation, DeviationKind, Operation};

/// Schema nodes of one response schema, and how deep it is read; past
/// either, anything is accepted as declared.
const MAX_NODES: usize = 4096;
const MAX_DEPTH: usize = 32;
/// Alternatives of one value that are looked through.
const MAX_ALTERNATIVES: usize = 64;
/// Problems one response reports.
const MAX_FOUND: usize = 5;

/// The response schema of one declared status.
pub(super) struct ResponseSchema {
    /// `200`, `2XX` or `DEFAULT`.
    pub(super) status: String,
    pub(super) validator: crate::json_schema::Validator,
    pub(super) shape: Shape,
}

/// What properties a schema declares, as a graph so that recursive schemas
/// stay finite.
pub(super) struct Shape {
    nodes: Vec<Node>,
    root: usize,
}

#[derive(Default)]
struct Node {
    properties: BTreeMap<String, usize>,
    additional: Option<usize>,
    items: Option<usize>,
    /// `allOf`, `oneOf` and `anyOf`: any of them may declare a property.
    branches: Vec<usize>,
    /// Anything is declared (`additionalProperties: true`,
    /// `patternProperties`, a free-form alternative, or past the bounds).
    open: bool,
}

struct Builder<'a, R> {
    resolve: R,
    nodes: Vec<Node>,
    /// Nodes by the schema they were read from (`$ref` cycles end here).
    seen: HashMap<*const Value, usize>,
    _doc: std::marker::PhantomData<&'a Value>,
}

impl<'a, R: Fn(&'a Value) -> &'a Value> Builder<'a, R> {
    fn add(&mut self, schema: &'a Value, depth: usize) -> usize {
        let schema = (self.resolve)(schema);
        if let Some(&at) = self.seen.get(&std::ptr::from_ref(schema)) {
            return at;
        }
        let at = self.nodes.len();
        self.nodes.push(Node::default());
        if depth >= MAX_DEPTH || at >= MAX_NODES {
            self.nodes[at].open = true;
            return at;
        }
        self.seen.insert(std::ptr::from_ref(schema), at);
        let mut node = Node::default();
        for combiner in ["allOf", "oneOf", "anyOf"] {
            for sub in schema[combiner].as_array().into_iter().flatten() {
                let branch = self.add(sub, depth + 1);
                // An alternative with nothing declared takes anything.
                if combiner != "allOf" && is_free((self.resolve)(sub)) {
                    node.open = true;
                }
                node.branches.push(branch);
            }
        }
        for (name, property) in schema["properties"].as_object().into_iter().flatten() {
            let child = self.add(property, depth + 1);
            node.properties.insert(name.clone(), child);
        }
        match &schema["additionalProperties"] {
            Value::Bool(true) => node.open = true,
            additional @ Value::Object(_) => {
                node.additional = Some(self.add(additional, depth + 1));
            }
            _ => {}
        }
        if schema.get("patternProperties").is_some() {
            node.open = true;
        }
        if let Some(items) = schema.get("items") {
            node.items = Some(self.add(items, depth + 1));
        }
        self.nodes[at] = node;
        at
    }
}

/// An object schema that declares nothing about its members.
fn is_free(schema: &Value) -> bool {
    matches!(schema["type"].as_str(), None | Some("object"))
        && [
            "properties",
            "additionalProperties",
            "allOf",
            "oneOf",
            "anyOf",
            "items",
            "enum",
            "const",
        ]
        .iter()
        .all(|k| schema.get(k).is_none())
}

impl Shape {
    pub(super) fn new<'a>(schema: &'a Value, resolve: impl Fn(&'a Value) -> &'a Value) -> Self {
        let mut builder = Builder {
            resolve,
            nodes: Vec::new(),
            seen: HashMap::new(),
            _doc: std::marker::PhantomData,
        };
        let root = builder.add(schema, 0);
        Self {
            nodes: builder.nodes,
            root,
        }
    }

    /// `at` and their alternatives.
    fn closure(&self, at: &[usize]) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::new();
        let mut pending = at.to_vec();
        while let Some(node) = pending.pop() {
            if out.len() >= MAX_ALTERNATIVES {
                break;
            }
            if !out.contains(&node) {
                out.push(node);
                pending.extend_from_slice(&self.nodes[node].branches);
            }
        }
        out
    }

    /// Append the paths of the properties of `value` that no schema of `at`
    /// declares. Bounded by the value: each is visited once.
    fn undeclared(&self, value: &Value, at: &[usize], path: &mut String, found: &mut Vec<String>) {
        if found.len() >= MAX_FOUND {
            return;
        }
        let nodes = self.closure(at);
        let open = nodes.iter().any(|&n| self.nodes[n].open);
        match value {
            Value::Object(map) => {
                let declares = nodes.iter().any(|&n| !self.nodes[n].properties.is_empty());
                for (name, value) in map {
                    let mut children: Vec<usize> = nodes
                        .iter()
                        .filter_map(|&n| self.nodes[n].properties.get(name).copied())
                        .collect();
                    if children.is_empty() {
                        children = nodes
                            .iter()
                            .filter_map(|&n| self.nodes[n].additional)
                            .collect();
                    }
                    let len = path.len();
                    path.push('/');
                    path.extend(name.chars().take(64));
                    if !children.is_empty() {
                        self.undeclared(value, &children, path, found);
                    } else if declares && !open && found.len() < MAX_FOUND {
                        found.push(path.clone());
                    }
                    path.truncate(len);
                }
            }
            Value::Array(items) => {
                let children: Vec<usize> =
                    nodes.iter().filter_map(|&n| self.nodes[n].items).collect();
                if children.is_empty() {
                    return;
                }
                for (i, value) in items.iter().enumerate() {
                    let len = path.len();
                    path.push('/');
                    path.push_str(&i.to_string());
                    self.undeclared(value, &children, path, found);
                    path.truncate(len);
                }
            }
            _ => {}
        }
    }
}

/// A validator message without the value it refuses (a response's values are
/// the data that must not reach a log).
fn without_value(message: &str) -> String {
    const TYPES: [&str; 8] = [
        "array", "boolean", "integer", "null", "number", "object", "string", "or",
    ];
    if message.ends_with(" is a required property") {
        // The name is the schema's.
        return message.to_string();
    }
    if let Some((_, types)) = message.rsplit_once(" is not of type ")
        && types.split(' ').all(|t| TYPES.contains(&t))
    {
        return format!("is not of type {types}");
    }
    "does not match the schema".to_string()
}

impl Operation {
    fn response_schema(&self, status: u16) -> Option<&ResponseSchema> {
        let exact = status.to_string();
        let class = format!("{}XX", status / 100);
        [exact.as_str(), class.as_str(), "DEFAULT"]
            .into_iter()
            .find_map(|key| self.response_schemas.iter().find(|s| s.status == key))
    }

    /// Whether any status of this operation has a response schema.
    pub fn declares_response_schemas(&self) -> bool {
        !self.response_schemas.is_empty()
    }

    /// Whether an answer with `headers` is NDJSON that the operation
    /// declares as such: its lines are not the one `application/json`
    /// document the response schema describes.
    pub fn answers_in_lines(&self, headers: &HeaderMap) -> bool {
        let mut types = headers.get_all(header::CONTENT_TYPE).iter();
        let (Some(only), None) = (types.next(), types.next()) else {
            return false;
        };
        let Ok(only) = only.to_str() else {
            return false;
        };
        let essence = only.split(';').next().unwrap_or(only).trim();
        let essence = essence.to_ascii_lowercase();
        super::is_ndjson_content_type(&essence) && self.response_content_types.contains(&essence)
    }

    /// Whether a response of `status` is held to a schema.
    pub fn has_response_schema(&self, status: u16) -> bool {
        self.response_schema(status).is_some()
    }

    /// The deviation of a JSON response body of `status` from its schema.
    pub fn check_response_schema(&self, status: u16, body: &[u8]) -> Option<ContractDeviation> {
        let schema = self.response_schema(status)?;
        let body = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
        if body.trim_ascii().is_empty() {
            return None;
        }
        let refuse = |found: &str| {
            Some(ContractDeviation::new(
                DeviationKind::ResponseSchemaViolation,
                status,
                format!(
                    "response of {} {} does not match its schema: {found}",
                    self.method, self.template
                ),
            ))
        };
        let Ok(value) = wafi_common::json::from_slice_unique(body) else {
            return refuse("it is not JSON");
        };
        let mut found: Vec<String> = Vec::new();
        match schema.validator.errors_json(body, MAX_FOUND) {
            Ok(errors) => found.extend(errors.iter().map(|e| {
                let path: String = e.path.chars().take(128).collect();
                format!("{path} {}", without_value(&e.message))
                    .trim_start()
                    .to_string()
            })),
            Err(_) => return refuse("it is not JSON"),
        }
        let mut undeclared = Vec::new();
        schema.shape.undeclared(
            &value,
            &[schema.shape.root],
            &mut String::new(),
            &mut undeclared,
        );
        found.extend(undeclared.iter().map(|p| format!("{p} is not declared")));
        if found.is_empty() {
            None
        } else {
            found.truncate(MAX_FOUND);
            refuse(&found.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::api::Spec;

    const DOC: &str = r##"
openapi: 3.0.3
info: {title: r, version: '1'}
paths:
  /users/{id}:
    get:
      responses:
        '200':
          content:
            application/json:
              schema: {$ref: "#/components/schemas/User"}
        '4XX':
          content:
            application/json:
              schema: {type: object, properties: {error: {type: string}}}
        default:
          content:
            application/json:
              schema: {type: object}
components:
  schemas:
    User:
      type: object
      required: [id, password]
      properties:
        id: {type: integer}
        name: {type: string, nullable: true}
        password: {type: string, writeOnly: true}
        friends: {type: array, items: {$ref: "#/components/schemas/User"}}
        labels: {type: object, additionalProperties: {type: string}}
        extra: {type: object}
        pet:
          anyOf:
            - {type: object, properties: {bark: {type: boolean}}}
            - {type: object, properties: {meow: {type: boolean}}}
        home:
          allOf:
            - {type: object, properties: {city: {type: string}}}
            - {type: object, properties: {zip: {type: string}}}
"##;

    fn spec() -> Spec {
        let doc = wafi_common::yaml::to_json(DOC).unwrap();
        Spec::compile_with(&doc, true).unwrap()
    }

    fn check(status: u16, body: &str) -> Option<String> {
        let op = spec().find_operation("GET", "/users/1").unwrap();
        op.check_response_schema(status, body.as_bytes())
            .map(|d| d.reason)
    }

    #[test]
    fn declared_responses_pass() {
        for body in [
            r#"{"id":1}"#,
            r#"{"id":1,"name":null,"labels":{"a":"b"},"extra":{"anything":1}}"#,
            r#"{"id":1,"friends":[{"id":2,"friends":[{"id":3}]}]}"#,
            r#"{"id":1,"pet":{"meow":true},"home":{"city":"x","zip":"1"}}"#,
        ] {
            assert_eq!(check(200, body), None, "{body}");
        }
        assert_eq!(check(404, r#"{"error":"no"}"#), None);
        assert_eq!(check(500, r#"{"stack":"trace"}"#), None);
    }

    #[test]
    fn undeclared_and_mistyped_fields_are_named_without_values() {
        let reason = check(200, r#"{"id":"secret-value","password_hash":"h4sh"}"#).unwrap();
        assert!(reason.contains("/id is not of type integer"), "{reason}");
        assert!(
            reason.contains("/password_hash is not declared"),
            "{reason}"
        );
        assert!(
            !reason.contains("secret-value") && !reason.contains("h4sh"),
            "{reason}"
        );
        let reason = check(200, r#"{"id":1,"friends":[{"id":2,"ssn":"1"}]}"#).unwrap();
        assert!(
            reason.contains("/friends/0/ssn is not declared"),
            "{reason}"
        );
        let reason = check(200, r#"{"id":1,"pet":{"purr":true}}"#).unwrap();
        assert!(reason.contains("/pet/purr"), "{reason}");
        let reason = check(200, r#"{"name":"a"}"#).unwrap();
        assert!(reason.contains("\"id\" is a required property"), "{reason}");
        assert!(!reason.contains("password"), "{reason}");
        let reason = check(404, r#"{"error":"x","trace":"y"}"#).unwrap();
        assert!(reason.contains("/trace is not declared"), "{reason}");
        assert!(check(200, "not json").unwrap().contains("not JSON"));
        assert!(
            check(200, r#"{"id":1,"id":2}"#)
                .unwrap()
                .contains("not JSON")
        );
    }

    #[test]
    fn requests_follow_the_openapi_meaning_of_the_schema() {
        let doc = wafi_common::yaml::to_json(
            "openapi: 3.0.3
info: {title: r, version: '1'}
paths:
  /u:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - {type: object, properties: {id: {type: integer, readOnly: true}, nick: {type: string, nullable: true}}}
                - {type: object, required: [id, nick]}
",
        )
        .unwrap();
        let op = Spec::compile(&doc)
            .unwrap()
            .find_operation("POST", "/u")
            .unwrap();
        let check = |body: &str| op.check_body(Some("application/json"), body.as_bytes());
        assert_eq!(check(r#"{"nick":null}"#), Ok(()));
        assert!(check(r#"{}"#).is_err());
        assert!(check(r#"{"nick":"a","id":1}"#).is_err());
    }

    #[test]
    fn nothing_is_compiled_unless_asked() {
        let doc = wafi_common::yaml::to_json(DOC).unwrap();
        let op = Spec::compile(&doc)
            .unwrap()
            .find_operation("GET", "/users/1")
            .unwrap();
        assert!(!op.has_response_schema(200));
    }
}
