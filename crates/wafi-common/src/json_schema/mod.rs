//! JSON Schema validation (drafts 4, 6, 7, 2019-09 and 2020-12, the last
//! the default), for request and response bodies: schemas compile once
//! into a graph of checks, which instances then go through.
//!
//! - References: `$ref` (to `$id`s, anchors and JSON pointers, resolved
//!   as URIs, RFC 3986), `$dynamicRef`/`$recursiveRef` against the dynamic
//!   scope; other documents come from a loader (files, for policy schemas).
//! - `unevaluatedProperties`/`unevaluatedItems` from the annotations of
//!   the subschemas that passed (tracked only where a schema has them).
//! - `format` is an assertion in drafts 4 to 7 and an annotation after,
//!   as the specification has it; unknown formats pass, and a format a
//!   later draft brought (`uuid` in draft 7, `date` in draft 6) is unknown
//!   to the drafts before it. Host names follow
//!   IDNA2008 and UTS #46 (`crate::idna`), `regex` is ECMA-262's
//!   syntax (`crate::ecma_regex`).
//! - `pattern` and `patternProperties` use the `regex` crate: matching
//!   takes linear time whatever the pattern (no ReDoS from a schema), and
//!   patterns it cannot run (lookaround, backreferences) refuse the
//!   schema when it loads rather than passing everything. The usual ones,
//!   `^`, sets each so many times, `$` (`^[A-Z]{2}[0-9]{4}$`), are matched
//!   a byte at a time without one ([`Sequence`](pattern::Sequence)), and
//!   built without one.
//! - Numbers are compared exactly, at any size and precision, when
//!   documents are read here ([`Validator::errors_json`],
//!   [`Validator::from_text`]): bodies and schema files are.
//!
//! Validation is on the request path, so the graph is made for going
//! through, as the `jsonschema` crate's is, and more:
//!
//! - [`Validator::is_valid`] takes a lean path: nothing reported, no
//!   path kept, each node's checks without its type (known to hold, see
//!   below); an object schema's `properties`, `additionalProperties` and
//!   `required` are one walk of the members, each name found by its
//!   length and first and last eight bytes in a small table ([`Names`]),
//!   as an `enum` of strings is. [`Validator::errors`] takes it first, and
//!   goes through again, reporting in the schema's order, only for an
//!   invalid instance.
//! - Each node knows the kinds of value (null, string, integer, ...) it
//!   passes whatever they are (it checks only their type, or nothing of
//!   them, or decides an `anyOf`/`oneOf` by them) and the kinds it may pass
//!   at all: a value of the first costs no call, one of none of the second
//!   fails without a look. A node of one check is that check.
//! - Annotations are bit sets of members' and items' places, kept only
//!   below a schema with `unevaluated*`, through the subschemas of the
//!   same value. Without dynamic references, no dynamic scope is kept and
//!   a node that is only a `$ref` is its target.
//! - Checks of the value alone, and the rarer ones, run out of line: every
//!   level of the recursion stays small.
//! - A [`Document`] reads its document (an OpenAPI description, mostly
//!   not schemas) only where its schemas and their references are.
//!
//! Checked against the JSON Schema Test Suite, its optional tests too
//! (`tests` below, where the suite is at hand).

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, ensure};
#[allow(unsafe_code)]
pub(crate) mod json;

use json::{Map, cmp_keys, same};
pub use json::{Number, ParseError, Value};

mod compile;
mod formats;
mod pattern;
mod uri;
mod validate;

use compile::{Compiler, DEFAULT_BASE, Location, strip_fragment};
use pattern::Pattern;
pub use uri::resolve;
use validate::{Ctx, Names};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Draft {
    D4,
    D6,
    D7,
    D2019,
    D2020,
}

impl Draft {
    fn from_uri(uri: &str) -> Option<Self> {
        let uri = uri.trim_end_matches('#');
        Some(
            match uri
                .trim_start_matches("https://")
                .trim_start_matches("http://")
            {
                "json-schema.org/draft-04/schema" => Draft::D4,
                "json-schema.org/draft-06/schema" => Draft::D6,
                "json-schema.org/draft-07/schema" => Draft::D7,
                "json-schema.org/draft/2019-09/schema" => Draft::D2019,
                "json-schema.org/draft/2020-12/schema" => Draft::D2020,
                _ => return None,
            },
        )
    }

    fn id_keyword(self) -> &'static str {
        if self == Draft::D4 { "id" } else { "$id" }
    }
}

/// A violation: where in the instance (a JSON pointer) and what.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub path: String,
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Where other documents come from: the JSON at an absolute URI.
pub type Loader = dyn Fn(&str) -> anyhow::Result<Value>;

/// Files (`file://` URIs) as JSON documents.
pub fn file_loader(uri: &str) -> anyhow::Result<Value> {
    let path = uri
        .strip_prefix("file://")
        .with_context(|| format!("cannot load {uri}: only files can"))?;
    let path = unescape(path).with_context(|| format!("{uri}: bad escapes"))?;
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    Value::parse(&text).with_context(|| format!("{path} is not JSON"))
}

/// A URI part with its %XX escapes decoded.
fn unescape(s: &str) -> anyhow::Result<String> {
    Ok(String::from_utf8(
        crate::percent::decode(s.as_bytes()).into_owned(),
    )?)
}

type NodeId = usize;

#[derive(Debug)]
enum Node {
    Bool(bool),
    Checks {
        resource: usize,
        checks: Vec<Check>,
        /// Has `unevaluated*`: what its subschemas evaluated is tracked.
        unevaluated: bool,
    },
}

#[derive(Clone, Debug)]
enum Type {
    Null,
    Boolean,
    Object,
    Array,
    Number,
    Integer,
    String,
}

#[derive(Clone, Debug)]
enum Format {
    DateTime,
    Date,
    Time,
    Email,
    /// With IDNA2008's rules for A-labels (draft 7 on).
    Hostname {
        idna: bool,
    },
    IdnHostname,
    Ipv4,
    Ipv6,
    Uri,
    UriReference,
    Iri,
    IriReference,
    IdnEmail,
    UriTemplate,
    Uuid,
    Regex,
    JsonPointer,
    RelativeJsonPointer,
    Duration,
}

// (A tag byte: a jump on it is one load, no decoding of a niche.)
#[derive(Clone, Debug)]
#[repr(u8)]
enum Check {
    Types {
        types: Vec<Type>,
        /// The kinds of value ([`kind`]) they take.
        mask: u8,
    },
    Enum(Vec<Value>),
    Const(Value),
    MultipleOf(Value),
    Maximum(Value, bool /* exclusive */),
    Minimum(Value, bool),
    MaxLength(u64),
    MinLength(u64),
    Pattern(Pattern),
    Format(Format),
    /// `contentEncoding: base64` and `contentMediaType: application/json`
    /// (asserted up to draft 7).
    Content {
        base64: bool,
        json: bool,
    },
    /// Items from `from` on (2020-12 `items`, `additionalItems`, the
    /// object form of `items` before).
    Items {
        from: usize,
        schema: NodeId,
    },
    Prefix(Vec<NodeId>),
    Contains {
        schema: NodeId,
        min: u64,
        max: Option<u64>,
        annotates: bool,
    },
    MaxItems(u64),
    MinItems(u64),
    Unique,
    /// The names, found also by [`Names`].
    Properties(Vec<(String, NodeId)>, Names),
    PatternProperties(Vec<(Pattern, NodeId)>),
    /// For the properties `properties` and `patternProperties` (of the
    /// same object) do not name.
    Additional {
        schema: NodeId,
        named: Vec<String>,
        patterns: Vec<Pattern>,
    },
    Required(Vec<String>),
    DependentRequired(Vec<(String, Vec<String>)>),
    DependentSchemas(Vec<(String, NodeId)>),
    PropertyNames(NodeId),
    MaxProperties(u64),
    MinProperties(u64),
    AllOf(Vec<NodeId>),
    AnyOf(Vec<NodeId>),
    OneOf(Vec<NodeId>),
    Not(NodeId),
    If {
        test: NodeId,
        then: Option<NodeId>,
        otherwise: Option<NodeId>,
    },
    Ref(NodeId),
    /// `$dynamicRef` (or `$recursiveRef`, with `name` None): the static
    /// target, and the anchor name looked up in the dynamic scope.
    DynamicRef {
        target: NodeId,
        name: Option<String>,
        recursive: bool,
    },
    UnevaluatedItems(NodeId),
    UnevaluatedProperties(NodeId),
    /// `properties` (with whether each is `required`), and
    /// `additionalProperties` if any, in one walk of the members: what
    /// [`fused`] makes of them where nothing is reported.
    Object {
        names: Names,
        /// By name: its subschema (and what is known of it), whether it
        /// is required.
        props: Vec<(NodeId, Kinds, bool)>,
        /// How many are required.
        required: usize,
        additional: Option<NodeId>,
    },
    /// An `enum` of strings only (where nothing is reported).
    Strings(Names),
    /// `allOf`, `anyOf` or `oneOf` with what is known of each subschema
    /// (where nothing is reported).
    Of(Of, Vec<(NodeId, Kinds)>),
}

#[derive(Clone, Copy, Debug)]
enum Of {
    All,
    Any,
    One,
}

impl Check {
    /// Whether it looks at the value alone (no subschemas).
    fn is_leaf(&self) -> bool {
        matches!(
            self,
            Check::Types { .. }
                | Check::Enum(_)
                | Check::Strings(_)
                | Check::Const(_)
                | Check::MultipleOf(_)
                | Check::Maximum(..)
                | Check::Minimum(..)
                | Check::MaxLength(_)
                | Check::MinLength(_)
                | Check::Pattern(_)
                | Check::Format(_)
                | Check::Content { .. }
                | Check::MaxItems(_)
                | Check::MinItems(_)
                | Check::Unique
                | Check::Required(_)
                | Check::DependentRequired(_)
                | Check::MaxProperties(_)
                | Check::MinProperties(_)
        )
    }

    /// Every subschema node it names.
    fn each_node(&mut self, f: &mut impl FnMut(&mut NodeId)) {
        match self {
            Check::Items { schema, .. }
            | Check::Contains { schema, .. }
            | Check::Additional { schema, .. } => f(schema),
            Check::PropertyNames(id)
            | Check::Not(id)
            | Check::Ref(id)
            | Check::UnevaluatedItems(id)
            | Check::UnevaluatedProperties(id) => f(id),
            Check::DynamicRef { target, .. } => f(target),
            Check::Prefix(ids) | Check::AllOf(ids) | Check::AnyOf(ids) | Check::OneOf(ids) => {
                ids.iter_mut().for_each(f)
            }
            Check::Properties(named, _) | Check::DependentSchemas(named) => {
                named.iter_mut().for_each(|(_, id)| f(id))
            }
            Check::PatternProperties(patterns) => patterns.iter_mut().for_each(|(_, id)| f(id)),
            Check::Object {
                props, additional, ..
            } => {
                props.iter_mut().for_each(|(id, ..)| f(id));
                additional.iter_mut().for_each(f);
            }
            Check::Of(_, nodes) => nodes.iter_mut().for_each(|(id, _)| f(id)),
            Check::If {
                test,
                then,
                otherwise,
            } => {
                f(test);
                then.iter_mut().chain(otherwise).for_each(f);
            }
            _ => {}
        }
    }
}

// Kinds of value, as bits. A number has one to three, each implying the
// one before: the masks of numbers' kinds hold the later ones with each
// (any number: all three), so a mask of several checks is their
// intersection.
const NULL: u8 = 1;
const BOOLEAN: u8 = 2;
const OBJECT: u8 = 4;
const ARRAY: u8 = 8;
const STRING: u8 = 16;
const NUMBER: u8 = 32;
/// An integer by value (drafts 6 on), as written (draft 4).
const INTEGER: u8 = 64;
const INTEGER_LITERAL: u8 = 128;
const ANY: u8 = u8::MAX;

/// [`kind`], but 0 for a number.
#[inline(always)]
fn tag(v: &Value) -> u8 {
    match v {
        Value::Null => NULL,
        Value::Bool(_) => BOOLEAN,
        Value::Object(_) => OBJECT,
        Value::Array(_) => ARRAY,
        Value::String(_) => STRING,
        Value::Number(_) => 0,
    }
}

#[inline]
fn kind(v: &Value) -> u8 {
    // (Constants alone: a table, not a jump.)
    let simple = match v {
        Value::Null => NULL,
        Value::Bool(_) => BOOLEAN,
        Value::Object(_) => OBJECT,
        Value::Array(_) => ARRAY,
        Value::String(_) => STRING,
        Value::Number(_) => 0,
    };
    match v {
        Value::Number(n) if simple == 0 => {
            NUMBER
                | (if n.is_integer(true) { INTEGER } else { 0 })
                | (if n.is_integer(false) {
                    INTEGER_LITERAL
                } else {
                    0
                })
        }
        _ => simple,
    }
}

/// A schema resource (a document, or a subschema with an `$id`).
#[derive(Debug, Default)]
struct Resource {
    /// `$dynamicAnchor`s: name, node.
    dynamic: Vec<(String, NodeId)>,
    /// `$recursiveAnchor: true` at its root.
    recursive: bool,
    root: Option<NodeId>,
}

/// Compiled schemas: the nodes of every schema compiled together.
#[derive(Debug)]
struct Graph {
    nodes: Vec<Node>,
    resources: Vec<Resource>,
    /// Whether any schema has `$dynamicRef` or `$recursiveRef` (the
    /// dynamic scope is tracked only then).
    dynamic: bool,
    /// By node: what is known of it before a look at the value.
    kinds: Vec<Kinds>,
    /// By node: its checks where nothing is reported or tracked ([`lean`]).
    lean: Vec<Box<[Check]>>,
}

/// What is known of node `id` (nothing, when `kinds` does not say yet).
fn known(kinds: &[Kinds], id: NodeId) -> Kinds {
    kinds.get(id).copied().unwrap_or(Kinds {
        trivial: 0,
        possible: ANY,
        leaf: false,
        one: false,
        none: false,
        cyclic: false,
    })
}

/// What a node is known to do with kinds of value ([`kind`]).
#[derive(Clone, Copy, Debug)]
struct Kinds {
    /// The kinds it passes whatever they are.
    trivial: u8,
    /// The kinds it may pass (others fail it).
    possible: u8,
    /// It has only checks of the value alone ([`Check::is_leaf`]).
    leaf: bool,
    /// It is one other check where nothing is reported or tracked.
    one: bool,
    /// It is no check there (a kind it may pass, it passes).
    none: bool,
    /// It is on a cycle of subschemas of the same value (`$ref`s that
    /// consume nothing of it): evaluated under [`Graph::once`].
    cyclic: bool,
}

/// A compiled schema.
#[derive(Clone, Debug)]
pub struct Validator {
    graph: Arc<Graph>,
    root: NodeId,
}

/// Schemas at several places of one document that is not itself a schema
/// (an OpenAPI description's request bodies), compiled together, so what
/// they share (its components) is compiled once. References resolve
/// within the document, which is read only where they and the schemas are.
pub struct Document<'a> {
    compiler: Compiler<'a>,
    base: String,
}

/// A document of the compiler: read whole (a schema), or read a subtree
/// at a time as its schemas are used (a document that is not one).
enum Doc<'a> {
    Whole(Arc<Value>),
    Parts {
        source: &'a crate::json::Value,
        /// The subtrees read, by pointer.
        parts: HashMap<String, Arc<Value>>,
    },
}

impl Validator {
    /// A schema of no other documents (references within it only).
    pub fn new(schema: &crate::json::Value) -> anyhow::Result<Self> {
        Self::from_value(&Value::from(schema))
    }

    /// As [`Validator::new`], for a schema read exactly ([`Value::parse`]).
    pub fn from_value(schema: &Value) -> anyhow::Result<Self> {
        Self::compile(schema, DEFAULT_BASE, None)
    }

    /// A schema whose relative references resolve against `base` (e.g.
    /// its file's URI) and whose other documents come from `loader`.
    pub fn with_loader(schema: &Value, base: &str, loader: &Loader) -> anyhow::Result<Self> {
        Self::compile(schema, base, Some(loader))
    }

    /// A schema's JSON text, its numbers read exactly, with a base and a
    /// loader as [`Validator::with_loader`].
    pub fn from_text(text: &str, base: &str, loader: &Loader) -> anyhow::Result<Self> {
        let schema = Value::parse(text).context("the schema is not JSON")?;
        Self::compile(&schema, base, Some(loader))
    }

    fn compile(schema: &Value, base: &str, loader: Option<&Loader>) -> anyhow::Result<Self> {
        let mut c = Compiler::new(loader);
        let base = strip_fragment(base).to_string();
        let draft = c.dialect(schema, Draft::D2020);
        c.add_document(&base, Arc::new(schema.clone()), draft, true)?;
        let root = c.node(
            &Location {
                doc: base.clone(),
                pointer: String::new(),
            },
            &base,
            draft,
        )?;
        Ok(Self {
            graph: c.graph(),
            root,
        })
    }

    pub fn is_valid(&self, instance: &Value) -> bool {
        if self.graph.dynamic {
            self.graph
                .eval(self.root, instance, &mut Ctx::new(0), false, None)
        } else {
            self.graph.valid(self.root, instance)
        }
    }

    /// The violations of a JSON document (its numbers read exactly), or
    /// why it is not JSON. Rejects duplicate object keys so schema checks
    /// cannot be bypassed via first-key-wins vs last-key-wins differentials.
    pub fn errors_json(&self, json: &[u8], limit: usize) -> Result<Vec<Error>, ParseError> {
        Ok(self.errors(&Value::parse_bytes_unique(json)?, limit))
    }

    /// The first `limit` violations of `instance` (none: valid).
    pub fn errors(&self, instance: &Value, limit: usize) -> Vec<Error> {
        // Valid, the usual: found without keeping track of where.
        if self.is_valid(instance) {
            return Vec::new();
        }
        let mut ctx = Ctx::new(limit.max(1));
        if !self.graph.eval(self.root, instance, &mut ctx, true, None) && ctx.errors.is_empty() {
            ctx.errors.push(Error {
                path: String::new(),
                message: "the instance is not valid".into(),
            });
        }
        ctx.errors.truncate(limit);
        ctx.errors
    }
}

/// A schema added to a [`Document`], until it is finished.
#[derive(Clone, Copy, Debug)]
pub struct Root(NodeId);

impl<'a> Document<'a> {
    pub fn new(doc: &'a crate::json::Value) -> anyhow::Result<Self> {
        let mut compiler = Compiler::new(None);
        let base = DEFAULT_BASE.to_string();
        compiler.docs.insert(
            base.clone(),
            Doc::Parts {
                source: doc,
                parts: HashMap::new(),
            },
        );
        compiler.resources.insert(
            base.clone(),
            (
                Location {
                    doc: base.clone(),
                    pointer: String::new(),
                },
                Draft::D2020,
            ),
        );
        Ok(Self { compiler, base })
    }

    /// The schema at `pointer` (a JSON pointer in the document).
    pub fn add(&mut self, pointer: &str) -> anyhow::Result<Root> {
        let at = Location {
            doc: self.base.clone(),
            pointer: pointer.to_string(),
        };
        ensure!(self.compiler.exists(&at), "no schema at #{pointer}");
        self.compiler.ensure_indexed(&at, Draft::D2020)?;
        let base = self.compiler.base_of(&at);
        Ok(Root(self.compiler.node(&at, &base, Draft::D2020)?))
    }

    /// The validators of the schemas added (by their [`Root`]s).
    pub fn finish(self) -> impl Fn(Root) -> Validator + use<> {
        let graph = self.compiler.graph();
        move |root| Validator {
            graph: graph.clone(),
            root: root.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pattern::{Sequence, ecma};
    use regex::Regex;

    /// Our value of a `crate::json!` literal.
    macro_rules! json {
        ($($t:tt)+) => {
            Value::from(&crate::json!($($t)+))
        };
    }

    #[test]
    fn validates_and_reports() {
        let v = Validator::from_value(&json!({
            "type": "object",
            "required": ["id", "items"],
            "properties": {
                "id": {"type": "integer", "minimum": 1},
                "items": {"type": "array", "items": {"$ref": "#/$defs/item"}, "maxItems": 2},
            },
            "additionalProperties": false,
            "$defs": {"item": {"type": "string", "pattern": "^[a-z]+$"}}
        }))
        .unwrap();
        assert!(v.is_valid(&json!({"id": 3, "items": ["a"]})));
        let errors = v.errors(&json!({"id": 0, "items": ["A", 1, "b"], "x": 1}), 5);
        let mut paths: Vec<&str> = errors.iter().map(|e| e.path.as_str()).collect();
        paths.sort();
        assert_eq!(
            paths,
            ["", "/id", "/items", "/items/0", "/items/1"],
            "{errors:?}"
        );
        assert_eq!(
            v.errors(&json!({"id": 0, "items": ["A", 1, "b"], "x": 1}), 2)
                .len(),
            2
        );
        assert!(
            v.errors(&json!({"id": 1}), 5)[0]
                .message
                .contains("\"items\" is a required property")
        );
    }

    #[test]
    fn refuses_bad_schemas() {
        assert!(Validator::from_value(&json!({"type": "nonsense"})).is_err());
        assert!(Validator::from_value(&json!({"minLength": -1})).is_err());
        assert!(Validator::from_value(&json!({"$ref": "#/nowhere"})).is_err());
        assert!(Validator::from_value(&json!({"$ref": "other.json"})).is_err());
        assert!(Validator::from_value(&json!({"pattern": "(?=x)"})).is_err());
        assert!(Validator::from_value(&json!({"anyOf": []})).is_err());
    }

    #[test]
    fn formats_are_asserted_where_their_draft_defines_them() {
        let check = |draft: &str, format: &str, value: &str| {
            Validator::from_value(&json!({"$schema": draft, "format": format}))
                .unwrap()
                .is_valid(&Value::String(value.into()))
        };
        let (d4, d6, d7) = (
            "http://json-schema.org/draft-04/schema#",
            "http://json-schema.org/draft-06/schema#",
            "http://json-schema.org/draft-07/schema#",
        );
        // Unknown to the draft: passes.
        assert!(check(d7, "uuid", "nope") && check(d7, "duration", "nope"));
        assert!(check(d4, "uri-reference", "\\\\") && check(d4, "json-pointer", "nope"));
        assert!(check(d6, "date", "nope") && check(d6, "regex", "("));
        // Defined: asserted.
        assert!(!check(d6, "json-pointer", "nope") && !check(d7, "date", "nope"));
        assert!(!check(d4, "ipv4", "1.2.3"));
    }

    /// Date and time formats meet text that is not ASCII: refused, wherever
    /// a character of two, three or four bytes falls.
    #[test]
    fn date_and_time_formats_take_any_text() {
        let d7 = "http://json-schema.org/draft-07/schema#";
        for format in ["date", "time", "date-time"] {
            let v = Validator::from_value(&json!({"$schema": d7, "format": format})).unwrap();
            for valid in ["2026-12-25", "00:00:00Z", "2026-12-25T00:00:00.5+08:00"] {
                for wide in ["\u{325}", "\u{2028}", "\u{1f600}"] {
                    for at in 0..valid.len() {
                        // Inserted before byte `at`, and in place of it.
                        let (head, tail) = valid.split_at(at);
                        for text in [
                            format!("{head}{wide}{tail}"),
                            format!("{head}{wide}{}", &tail[1..]),
                        ] {
                            let refused = !v.is_valid(&Value::String(text.clone()));
                            assert!(refused, "{format} {text:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn names_are_found_whatever_their_heads() {
        // Long names alike in length and first and last eight bytes.
        let long = |middle: &str| format!("prefix--{middle}--suffix");
        for count in [3, 20] {
            let mut list: Vec<String> = (0..count).map(|i| format!("k{i}")).collect();
            list.extend([
                long("aa"),
                long("ab"),
                "".into(),
                "abc".into(),
                "abcdefgh".into(),
            ]);
            let names = Names::new(list.clone());
            for (i, name) in list.iter().enumerate() {
                assert_eq!(names.find(name), Some(i), "{name}");
            }
            for absent in [
                long("ac"),
                "ab".into(),
                "abcdefg".into(),
                "k".into(),
                "x".repeat(40),
            ] {
                assert_eq!(names.find(&absent), None, "{absent}");
            }
        }
    }

    #[test]
    fn reads_documents_where_their_schemas_are() {
        let doc = crate::json!({
            "paths": {
                "/a": {"post": {"schema": {"$ref": "#/components/schemas/item"}}},
                "/b": {"post": {"schema": {
                    "type": "object",
                    "properties": {
                        "items": {"type": "array", "items": {"$ref": "#/components/schemas/item"}},
                        "first": {"$ref": "#/paths/~1a/post/schema"}
                    },
                    "additionalProperties": false,
                    "required": ["items"]
                }}},
                "/c": {"post": {"schema": {"$ref": "#/components/schemas/missing"}}}
            },
            "components": {"schemas": {"item": {
                "type": "object",
                "properties": {"n": {"type": "integer", "minimum": 1}},
                "required": ["n"]
            }}}
        });
        let mut d = Document::new(&doc).unwrap();
        assert!(d.add("/paths/~1c/post/schema").is_err());
        assert!(d.add("/paths/~1d").is_err());
        let mut d = Document::new(&doc).unwrap();
        let a = d.add("/paths/~1a/post/schema").unwrap();
        let b = d.add("/paths/~1b/post/schema").unwrap();
        let validator = d.finish();
        let (a, b) = (validator(a), validator(b));
        assert!(a.is_valid(&json!({"n": 2})) && !a.is_valid(&json!({"n": 0})));
        assert!(b.is_valid(&json!({"items": [{"n": 1}], "first": {"n": 5}})));
        // Reported in the schema's order, as unreported they are not.
        let errors = b.errors(&json!({"items": [{"n": 0}, {}], "x": 1}), 5);
        let messages: Vec<String> = errors
            .iter()
            .map(|e| format!("{}: {}", e.path, e.message))
            .collect();
        assert_eq!(
            messages,
            [
                ": additional property \"x\" is not allowed",
                "/items/0/n: 0 is not at least 1",
                "/items/1: \"n\" is a required property",
            ]
        );
        assert!(!b.is_valid(&json!({"first": {"n": 5}})));
    }

    #[test]
    fn kinds_decide_without_a_look() {
        // Types alone, through references; integers by value from draft 6,
        // as written in draft 4.
        let v = Validator::from_value(&json!({
            "items": {"oneOf": [{"$ref": "#/$defs/int"}, {"type": "string"}, {"enum": [1.5, null]}]},
            "$defs": {"int": {"type": "integer"}}
        }))
        .unwrap();
        assert!(v.is_valid(&Value::parse(r#"[1, 2.0, "x", 1.50, null]"#).unwrap()));
        assert!(!v.is_valid(&Value::parse("[2.5]").unwrap()));
        assert!(!v.is_valid(&Value::parse("[true]").unwrap()));
        let d4 = Validator::from_value(&json!({
            "$schema": "http://json-schema.org/draft-04/schema#",
            "items": {"type": "integer"}
        }))
        .unwrap();
        assert!(d4.is_valid(&Value::parse("[1, -0]").unwrap()));
        assert!(!d4.is_valid(&Value::parse("[1.0]").unwrap()));
        assert_eq!(d4.errors(&Value::parse("[1.0]").unwrap(), 5)[0].path, "/0");
    }

    #[test]
    fn sequences_match_as_regexes_do() {
        let sequences = [
            "^[A-Z]{3}-[0-9]{4}$",
            "^\\+[1-9][0-9]{6,14}$",
            "^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$",
            "^[A-Za-z][A-Za-z0-9 &-]*$",
            "^[a-z_]{1,32}$",
            "^[-a]+b?$",
            "^\\d+\\.\\d*$",
            "^\\w{2,}$",
            "^a*b*c+$",
            "^$",
            "^x{0}y{2,}z?$",
            "^[\\]\\\\]{1,2}[.][/]$",
        ];
        let regexes = [
            "^a*a$", // (overlap: greedy would fail)
            "^[a-z]*[0-9]?[a-z]$",
            "a+",     // (unanchored)
            "^[^a]$", // (negated)
            "^.+$",
            "^(ab)+$",
            "^a{2,5}?$", // (lazy)
            "^\\s+$",
            "^[\\d-z]$", // (a range from a class)
            "^[a-c-e]$",
            "^a{0,5000}$", // (the regex crate's limit decides)
            "^\\<$",
            "^é+$",
        ];
        for p in regexes {
            assert!(Sequence::parse(p).is_none(), "{p}");
        }
        let alphabet = [
            "", "a", "b", "c", "x", "y", "z", "A", "Z", "0", "9", "-", "+", " ", "&", "_", ".",
            "/", "]", "\\", "é", "\n",
        ];
        for p in sequences {
            let sequence = Sequence::parse(p).unwrap_or_else(|| panic!("{p}"));
            let re = Regex::new(&ecma(p)).unwrap();
            // Every string of up to four of the alphabet, and some longer.
            let mut strings = vec![String::new()];
            for _ in 0..4 {
                strings = strings
                    .iter()
                    .flat_map(|s| alphabet.iter().map(move |a| format!("{s}{a}")))
                    .collect();
                for s in &strings {
                    assert_eq!(sequence.is_match(s.as_bytes()), re.is_match(s), "{p} {s:?}");
                }
            }
            for s in [
                "ABC-1234",
                "+441234567",
                "GB82WEST12345698765432",
                "Ab 1&-x",
                "12.",
                "1.5",
            ] {
                assert_eq!(sequence.is_match(s.as_bytes()), re.is_match(s), "{p} {s:?}");
            }
        }
    }

    #[test]
    fn resolves_uris() {
        let r = |b: &str, x: &str| resolve(b, x).unwrap();
        assert_eq!(r("http://a/b/c/d;p?q", "g"), "http://a/b/c/g");
        assert_eq!(r("http://a/b/c/d;p?q", "../g"), "http://a/b/g");
        assert_eq!(r("http://a/b/c/d;p?q", "/g"), "http://a/g");
        assert_eq!(r("http://a/b/c/d;p?q", "#s"), "http://a/b/c/d;p?q#s");
        assert_eq!(r("http://a/b/c/d;p?q", "../../../g"), "http://a/g");
        assert_eq!(
            r("json-schema:///", "item.json"),
            "json-schema:///item.json"
        );
        assert_eq!(
            r("file:///etc/wafi/a.json", "defs/b.json#/x"),
            "file:///etc/wafi/defs/b.json#/x"
        );
        assert_eq!(
            r("urn:uuid:deadbeef-1234-ffff-ffff-4321feebdaed", "#foo"),
            "urn:uuid:deadbeef-1234-ffff-ffff-4321feebdaed#foo"
        );
    }

    /// The JSON Schema Test Suite, where at hand (WAFI_TEST_JSON_SCHEMA
    /// names its `validation` directory): every test case, required and
    /// optional, of drafts 4 to 2020-12, except those that need the drafts'
    /// meta-schemas (not embedded here) or regex lookaround; `format`
    /// assertions in the drafts that assert them.
    #[test]
    fn json_schema_test_suite() {
        let Some(dir) = crate::test_env::require("WAFI_TEST_JSON_SCHEMA") else {
            return;
        };
        let compatible = |rule: Option<&str>, version: u32| -> bool {
            let Some(rule) = rule else { return true };
            let mut valid = true;
            for constraint in rule.split(',') {
                let (op, number) = if let Some(n) = constraint.strip_prefix("<=") {
                    ("<=", n)
                } else if let Some(n) = constraint.strip_prefix('=') {
                    ("=", n)
                } else {
                    ("", constraint)
                };
                let n: u32 = number.parse().unwrap();
                valid = match op {
                    "<=" => version <= n,
                    "=" => version == n,
                    _ => version >= n,
                };
                if version <= n {
                    break;
                }
            }
            valid
        };
        let implemented = |file: &str| {
            [
                "format-date-time",
                "format-date.",
                "format-time",
                "format-email",
                "format-hostname",
                "format-ipv4",
                "format-ipv6",
                "format-uri.",
                "format-uri-reference",
                "format-uuid",
                "format-regex",
                "format-json-pointer",
                "format-relative-json-pointer",
                "format-duration",
                "format-unknown",
                "format-iri",
                "format-idn-email",
                "format-idn-hostname",
                "format-uri-template",
            ]
            .iter()
            .any(|f| file.starts_with(f))
        };
        let mut failures = Vec::new();
        let (mut passed, mut skipped) = (0, 0);
        for (version, draft) in [
            (4, "http://json-schema.org/draft-04/schema#"),
            (6, "http://json-schema.org/draft-06/schema#"),
            (7, "http://json-schema.org/draft-07/schema#"),
            (2019, "https://json-schema.org/draft/2019-09/schema"),
            (2020, "https://json-schema.org/draft/2020-12/schema"),
        ] {
            let with_dialect = |schema: &Value| -> Value {
                let mut schema = schema.clone();
                if let Some(object) = schema.as_object_mut()
                    && !object.contains_key("$schema")
                {
                    object.insert("$schema".to_string(), Value::String(draft.to_string()));
                }
                schema
            };
            // The required tests and the optional ones.
            let mut files: Vec<_> = ["tests", "tests/optional"]
                .iter()
                .flat_map(|sub| std::fs::read_dir(format!("{dir}/{sub}")).unwrap())
                .map(|f| f.unwrap().path())
                .collect();
            files.sort();
            for path in files {
                if path.extension().is_none_or(|e| e != "json") {
                    continue;
                }
                let file = path.file_name().unwrap().to_string_lossy().into_owned();
                let doc: Value = Value::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
                for case in doc["tests"].as_array().unwrap() {
                    let count = case["tests"].as_array().unwrap().len();
                    if !compatible(case["compatibility"].as_str(), version) {
                        continue;
                    }
                    let tags: Vec<&str> = case["tags"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect();
                    let asserting = version <= 7;
                    if (tags.contains(&"format-assertion") && !(asserting && implemented(&file)))
                        || (tags.contains(&"format-annotation") && asserting)
                    {
                        skipped += count;
                        continue;
                    }
                    // Booleans are no draft 4 schemas.
                    if version == 4 && case["schema"].is_boolean() {
                        skipped += count;
                        continue;
                    }
                    let external: HashMap<String, Value> = case["externalSchemas"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(uri, schema)| (uri.clone(), with_dialect(schema)))
                        .collect();
                    let loader = move |uri: &str| -> anyhow::Result<Value> {
                        external
                            .get(uri)
                            .cloned()
                            .with_context(|| format!("no external schema {uri}"))
                    };
                    let name = format!("draft{version} {file} {}", case["description"]);
                    let validator = match Validator::with_loader(
                        &with_dialect(&case["schema"]),
                        DEFAULT_BASE,
                        &loader,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            let text = format!("{e:#}");
                            if text.contains("json-schema.org") || text.contains("is not supported")
                            {
                                skipped += count;
                            } else {
                                failures.push(format!("{name}: compile: {text}"));
                            }
                            continue;
                        }
                    };
                    for test in case["tests"].as_array().unwrap() {
                        let want = test["valid"].as_bool().unwrap();
                        if validator.is_valid(&test["data"]) == want
                            && validator.errors(&test["data"], 5).is_empty() == want
                        {
                            passed += 1;
                        } else {
                            failures.push(format!("{name} / {}: want {want}", test["description"]));
                        }
                    }
                }
            }
        }
        eprintln!(
            "JSON Schema Test Suite: {passed} passed, {skipped} skipped, {} failed",
            failures.len()
        );
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn unique_items_compares_big_numbers_exactly_and_stays_linear() {
        let schema =
            Validator::compile(&Value::parse(r#"{"uniqueItems": true}"#).unwrap(), "", None)
                .unwrap();
        // Distinct 100-bit integers that collide when converted to f64.
        let distinct = Value::parse(
            "[1000000000000000000001, 1000000000000000000002, 1000000000000000000003]",
        )
        .unwrap();
        assert!(schema.is_valid(&distinct));
        // Equivalent representations across Small and Big / exponents / -0.0.
        for dup in [
            "[1, 1.0]",
            "[100, 1e2]",
            "[0, -0.0]",
            "[1000000000000000000000, 1e21]",
        ] {
            let v = Value::parse(dup).unwrap();
            assert!(
                !schema.is_valid(&v),
                "must detect duplicate numbers in {dup}"
            );
        }
        // Large array of f64-colliding big integers must finish without quadratic blowup.
        let mut raw = String::from("[");
        for i in 0..2_000u64 {
            if i > 0 {
                raw.push(',');
            }
            raw.push_str(&format!("1000000000000000000000000000000{i:04}"));
        }
        raw.push(']');
        let big_arr = Value::parse(&raw).unwrap();
        assert!(schema.is_valid(&big_arr));
    }

    #[test]
    fn duplicate_json_object_keys_are_rejected() {
        assert!(Value::parse_unique(r#"{"role":"user","role":"admin"}"#).is_err());
        assert!(Value::parse_unique(r#"{"a":{"k":1,"k":2}}"#).is_err());
        assert!(Value::parse_unique(r#"{"a":1,"b":2}"#).is_ok());

        let schema = Validator::compile(
            &Value::parse(r#"{"type":"object","properties":{"role":{"enum":["user"]}}}"#).unwrap(),
            "",
            None,
        )
        .unwrap();
        assert!(
            schema
                .errors_json(br#"{"role":"admin","role":"user"}"#, 5)
                .is_err()
        );
        assert!(
            schema
                .errors_json(br#"{"role":"user"}"#, 5)
                .unwrap()
                .is_empty()
        );
    }
}
