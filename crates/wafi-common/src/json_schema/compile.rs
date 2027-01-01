//! Compiling schemas into the graph of checks: the documents, their
//! `$id`s, anchors and references, and what each node is known to pass.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, bail, ensure};

use super::pattern::Pattern;
use super::uri::resolve;
use super::validate::Names;
use super::{
    ANY, ARRAY, BOOLEAN, Check, Doc, Draft, Format, Graph, INTEGER, INTEGER_LITERAL, Kinds, Loader,
    Map, NULL, NUMBER, Node, NodeId, OBJECT, Of, Resource, STRING, Type, Value, json, kind, known,
    unescape,
};

/// By node, the kinds of value it may pass at all: a value of no kind in
/// the mask fails (its type, or an enum, rules it out). Through
/// references, as far as a few rounds get (more kinds is only slower).
fn possible(nodes: &[Node]) -> Vec<u8> {
    let of_value = |v: &Value| match v {
        Value::Number(_) => NUMBER | INTEGER | INTEGER_LITERAL,
        v => kind(v),
    };
    let mut possible = vec![ANY; nodes.len()];
    for _ in 0..4 {
        let mut changed = false;
        for id in (0..nodes.len()).rev() {
            let mask = match &nodes[id] {
                Node::Bool(true) => ANY,
                Node::Bool(false) => 0,
                Node::Checks { checks, .. } => checks.iter().fold(ANY, |mask, check| {
                    mask & match check {
                        Check::Types { mask, .. } => *mask,
                        Check::Enum(values) => values.iter().fold(0, |m, v| m | of_value(v)),
                        Check::Const(value) => of_value(value),
                        Check::Strings(_) => STRING,
                        Check::Ref(to) => possible[*to],
                        Check::AllOf(ids) => ids.iter().fold(ANY, |m, id| m & possible[*id]),
                        // (One of them must pass.)
                        Check::AnyOf(ids) | Check::OneOf(ids) => {
                            ids.iter().fold(0, |m, id| m | possible[*id])
                        }
                        _ => ANY,
                    }
                }),
            };
            changed |= mask != possible[id];
            possible[id] = mask;
        }
        if !changed {
            break;
        }
    }
    possible
}

/// By node, the kinds of value it passes whatever they are (it checks
/// nothing of them, or only their type), and so evaluates nothing of: a
/// value of a kind in the mask (any bit of its kind) passes. Through
/// references, as far as a few rounds get (fewer kinds is only slower).
fn trivial(nodes: &[Node], possible: &[u8]) -> Vec<u8> {
    // Kinds a value has one bit of (not numbers): where `anyOf` and `oneOf`
    // are decided by what their subschemas are known to do.
    const SINGLE: u8 = NULL | BOOLEAN | OBJECT | ARRAY | STRING;
    let mut trivial = vec![0u8; nodes.len()];
    for _ in 0..4 {
        let mut changed = false;
        // Subschemas mostly come after theirs: last first.
        for id in (0..nodes.len()).rev() {
            let mask = match &nodes[id] {
                Node::Bool(true) => ANY,
                Node::Bool(false) => 0,
                Node::Checks { checks, .. } => checks.iter().fold(ANY, |mask, check| {
                    mask & match check {
                        Check::Types { mask, .. } => *mask,
                        Check::MultipleOf(_) | Check::Maximum(..) | Check::Minimum(..) => {
                            !(NUMBER | INTEGER | INTEGER_LITERAL)
                        }
                        Check::MaxLength(_)
                        | Check::MinLength(_)
                        | Check::Pattern(_)
                        | Check::Format(_)
                        | Check::Content { .. } => !STRING,
                        Check::Prefix(_)
                        | Check::Items { .. }
                        | Check::Contains { .. }
                        | Check::MaxItems(_)
                        | Check::MinItems(_)
                        | Check::Unique
                        | Check::UnevaluatedItems(_) => !ARRAY,
                        Check::Properties(..)
                        | Check::PatternProperties(_)
                        | Check::Additional { .. }
                        | Check::Required(_)
                        | Check::DependentRequired(_)
                        | Check::DependentSchemas(_)
                        | Check::PropertyNames(_)
                        | Check::MaxProperties(_)
                        | Check::MinProperties(_)
                        | Check::UnevaluatedProperties(_)
                        | Check::Object { .. } => !OBJECT,
                        Check::Of(..) => 0,
                        Check::Ref(to) => trivial[*to],
                        Check::AllOf(ids) => ids.iter().fold(ANY, |m, id| m & trivial[*id]),
                        // Some (`anyOf`) or one (`oneOf`) subschema passes
                        // whatever, and every other fails whatever (so no
                        // annotations are lost).
                        Check::AnyOf(ids) | Check::OneOf(ids) => {
                            let (mut once, mut twice, mut decided) = (0u8, 0u8, ANY);
                            for id in ids {
                                twice |= once & trivial[*id];
                                once |= trivial[*id];
                                decided &= trivial[*id] | !possible[*id];
                            }
                            let passing = if matches!(check, Check::OneOf(_)) {
                                once & !twice
                            } else {
                                once
                            };
                            passing & decided & SINGLE
                        }
                        Check::Enum(_)
                        | Check::Strings(_)
                        | Check::Const(_)
                        | Check::Not(_)
                        | Check::If { .. }
                        | Check::DynamicRef { .. } => 0,
                    }
                }),
            };
            changed |= mask != trivial[id];
            trivial[id] = mask;
        }
        if !changed {
            break;
        }
    }
    trivial
}

/// A node's checks where nothing is reported (so their order is free) or
/// tracked, and the value's kind is among those the node may pass: its
/// type is then known to hold, and goes; `properties` with
/// `additionalProperties` (without `patternProperties`) and `required` (if
/// it names only properties) are one [`Check::Object`].
fn lean(checks: &[Check], kinds: &[Kinds]) -> Box<[Check]> {
    let mut lean: Vec<Check> = fused(checks, kinds).unwrap_or_else(|| checks.to_vec());
    // (Items that pass whatever they are need no look either.)
    lean.retain(|c| match c {
        Check::Types { .. } => false,
        Check::Items { schema, .. } => known(kinds, *schema).trivial != ANY,
        _ => true,
    });
    for check in &mut lean {
        let of = match check {
            Check::AllOf(nodes) => Some((Of::All, nodes)),
            Check::AnyOf(nodes) => Some((Of::Any, nodes)),
            Check::OneOf(nodes) => Some((Of::One, nodes)),
            _ => None,
        };
        if let Some((of, nodes)) = of {
            *check = Check::Of(
                of,
                nodes.iter().map(|id| (*id, known(kinds, *id))).collect(),
            );
        }
        if let Check::Enum(values) = check
            && let Some(strings) = values
                .iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
        {
            *check = Check::Strings(Names::new(strings));
        }
    }
    lean.into_boxed_slice()
}

fn fused(checks: &[Check], kinds: &[Kinds]) -> Option<Vec<Check>> {
    let props = checks.iter().find_map(|c| match c {
        Check::Properties(props, _) => Some(props),
        _ => None,
    })?;
    let unfusable = |c: &Check| match c {
        Check::PatternProperties(_) => true,
        Check::Additional { patterns, .. } => !patterns.is_empty(),
        _ => false,
    };
    if checks.iter().any(unfusable) {
        return None;
    }
    let additional = checks.iter().find_map(|c| match c {
        Check::Additional { schema, .. } => Some(*schema),
        _ => None,
    });
    let mut required = vec![false; props.len()];
    let names = checks.iter().find_map(|c| match c {
        Check::Required(names) => Some(names),
        _ => None,
    });
    let fuse_required = names.is_some_and(|names| {
        names.iter().all(|n| {
            props
                .binary_search_by(|(k, _)| k.as_str().cmp(n))
                .map(|i| required[i] = true)
                .is_ok()
        })
    });
    if !fuse_required {
        required.fill(false);
    }
    let fused = |c: &Check| match c {
        Check::Properties(..) | Check::Additional { .. } => true,
        Check::Required(_) => fuse_required,
        _ => false,
    };
    let mut fast = vec![Check::Object {
        required: required.iter().filter(|r| **r).count(),
        names: Names::new(props.iter().map(|(name, _)| name.clone()).collect()),
        props: props
            .iter()
            .zip(required)
            .map(|((_, id), required)| (*id, known(kinds, *id), required))
            .collect(),
        additional,
    }];
    fast.extend(checks.iter().filter(|c| !fused(c)).cloned());
    Some(fast)
}

/// The nodes on a cycle of subschemas of one value: `$ref`s, `allOf`, `if`
/// and the like (not `items`, `properties`, ...: those go into the value),
/// a `$dynamicRef` to every anchor of its name, a `$recursiveRef` to every
/// recursive root. Evaluating one may come back to it on the same value
/// without end (`{"$ref": "#"}`); it is guarded there ([`Graph::once`]).
fn cyclic(nodes: &[Node], resources: &[Resource]) -> Vec<NodeId> {
    let edges: Vec<Vec<NodeId>> = nodes
        .iter()
        .map(|node| {
            let Node::Checks { checks, .. } = node else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for check in checks {
                match check {
                    Check::Ref(to) | Check::Not(to) => out.push(*to),
                    Check::AllOf(ids) | Check::AnyOf(ids) | Check::OneOf(ids) => out.extend(ids),
                    Check::If {
                        test,
                        then,
                        otherwise,
                    } => out.extend([Some(*test), *then, *otherwise].into_iter().flatten()),
                    Check::DependentSchemas(deps) => out.extend(deps.iter().map(|(_, id)| *id)),
                    Check::DynamicRef {
                        target,
                        name,
                        recursive,
                    } => {
                        out.push(*target);
                        for r in resources {
                            if *recursive && r.recursive {
                                out.extend(r.root);
                            }
                            if let Some(name) = name {
                                out.extend(
                                    r.dynamic
                                        .iter()
                                        .filter(|(n, _)| n == name)
                                        .map(|(_, id)| *id),
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
            out
        })
        .collect();
    // Tarjan's strongly connected components, without recursion.
    let n = nodes.len();
    let (mut index, mut low, mut on) = (vec![usize::MAX; n], vec![0; n], vec![false; n]);
    let (mut stack, mut next, mut out) = (Vec::new(), 0, Vec::new());
    for start in 0..n {
        if index[start] != usize::MAX {
            continue;
        }
        let mut work = vec![(start, 0usize)];
        while let Some(&(v, edge)) = work.last() {
            if edge == 0 && index[v] == usize::MAX {
                index[v] = next;
                low[v] = next;
                next += 1;
                stack.push(v);
                on[v] = true;
            }
            if let Some(&w) = edges[v].get(edge) {
                work.last_mut().expect("on the stack").1 += 1;
                if index[w] == usize::MAX {
                    work.push((w, 0));
                } else if on[w] {
                    low[v] = low[v].min(index[w]);
                }
                continue;
            }
            work.pop();
            if let Some(&(parent, _)) = work.last() {
                low[parent] = low[parent].min(low[v]);
            }
            if low[v] == index[v] {
                let mut component = Vec::new();
                while let Some(w) = stack.pop() {
                    on[w] = false;
                    component.push(w);
                    if w == v {
                        break;
                    }
                }
                if component.len() > 1 || edges[v].contains(&v) {
                    out.extend(component);
                }
            }
        }
    }
    out
}

/// Where a subschema is: its document, a JSON pointer in it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Location {
    pub(super) doc: String,
    pub(super) pointer: String,
}

/// Values by location: by document, then pointer (looked up without
/// building a [`Location`]).
#[derive(Default)]
struct ByLocation<T>(HashMap<String, HashMap<String, T>>);

impl<T> ByLocation<T> {
    fn insert(&mut self, at: &Location, value: T) {
        self.0
            .entry(at.doc.clone())
            .or_default()
            .insert(at.pointer.clone(), value);
    }

    fn get(&self, doc: &str, pointer: &str) -> Option<&T> {
        self.0.get(doc)?.get(pointer)
    }

    /// Whether `at` is one of the locations or below one.
    fn within(&self, at: &Location) -> bool {
        let Some(pointers) = self.0.get(&at.doc) else {
            return false;
        };
        let mut pointer = at.pointer.as_str();
        loop {
            if pointers.contains_key(pointer) {
                return true;
            }
            match pointer.rfind('/') {
                Some(cut) => pointer = &pointer[..cut],
                None => return false,
            }
        }
    }
}

pub(super) struct Compiler<'l> {
    loader: Option<&'l Loader>,
    pub(super) docs: HashMap<String, Doc<'l>>,
    /// Subtrees whose `$id`s and anchors are recorded.
    indexed: ByLocation<()>,
    /// Absolute URIs (no fragment) of resources: their location, draft.
    pub(super) resources: HashMap<String, (Location, Draft)>,
    /// The locations of schemas with an `$id`, and its URI.
    ids: ByLocation<String>,
    /// (resource URI, anchor name): location.
    anchors: HashMap<(String, String), Location>,
    dynamic_anchors: HashMap<(String, String), Location>,
    compiled: HashMap<Location, NodeId>,
    /// Meta-schemas other than the drafts': their draft, and whether they
    /// have the validation vocabulary.
    metaschemas: HashMap<String, (Draft, bool, bool)>,
    /// Schemas (with all below them) whose meta-schema has no validation
    /// vocabulary.
    no_validation: ByLocation<()>,
    /// Schemas (with all below them) whose meta-schema has the
    /// format-assertion vocabulary.
    format_assertion: ByLocation<()>,
    nodes: Vec<Option<Node>>,
    resource_ids: HashMap<String, usize>,
    out_resources: Vec<Resource>,
    dynamic: bool,
    /// Patterns' regexes.
    pub(super) regexes: HashMap<String, Pattern>,
}

pub(super) const DEFAULT_BASE: &str = "json-schema:///";

impl<'l> Compiler<'l> {
    pub(super) fn new(loader: Option<&'l Loader>) -> Compiler<'l> {
        Compiler {
            loader,
            docs: HashMap::new(),
            indexed: ByLocation::default(),
            resources: HashMap::new(),
            ids: ByLocation::default(),
            anchors: HashMap::new(),
            dynamic_anchors: HashMap::new(),
            compiled: HashMap::new(),
            metaschemas: HashMap::new(),
            no_validation: ByLocation::default(),
            format_assertion: ByLocation::default(),
            nodes: Vec::new(),
            resource_ids: HashMap::new(),
            out_resources: Vec::new(),
            dynamic: false,
            regexes: HashMap::new(),
        }
    }

    pub(super) fn graph(self) -> Arc<Graph> {
        let mut nodes: Vec<Node> = self
            .nodes
            .into_iter()
            .map(|n| n.expect("every node compiled"))
            .collect();
        // Without dynamic references, a node that is only a `$ref` is its
        // target (entering its resource changes nothing).
        if !self.dynamic {
            let target = |id: NodeId| match &nodes[id] {
                Node::Checks {
                    checks,
                    unevaluated: false,
                    ..
                } => match checks.as_slice() {
                    [Check::Ref(to)] => Some(*to),
                    _ => None,
                },
                _ => None,
            };
            let alias: Vec<NodeId> = (0..nodes.len())
                .map(|mut id| {
                    // (A cycle of references stays one.)
                    for _ in 0..32 {
                        match target(id) {
                            Some(to) => id = to,
                            None => break,
                        }
                    }
                    id
                })
                .collect();
            for node in &mut nodes {
                if let Node::Checks { checks, .. } = node {
                    for check in checks {
                        check.each_node(&mut |id| *id = alias[*id]);
                    }
                }
            }
        }
        let possible = possible(&nodes);
        let mut kinds: Vec<Kinds> = trivial(&nodes, &possible)
            .into_iter()
            .zip(possible)
            .zip(&nodes)
            .map(|((trivial, possible), node)| Kinds {
                trivial,
                possible,
                leaf: matches!(node, Node::Checks { checks, .. } if checks.iter().all(Check::is_leaf)),
                one: false,
                none: false,
                cyclic: false,
            })
            .collect();
        let lean_of = |kinds: &[Kinds]| -> Vec<Box<[Check]>> {
            nodes
                .iter()
                .map(|n| match n {
                    Node::Checks { checks, .. } => lean(checks, kinds),
                    Node::Bool(_) => Box::default(),
                })
                .collect()
        };
        // Which nodes are one check or none, then the checks again with
        // that known (they hold their subschemas' kinds).
        let shapes: Vec<usize> = lean_of(&kinds).iter().map(|l| l.len()).collect();
        for ((k, len), node) in kinds.iter_mut().zip(shapes).zip(&nodes) {
            let plain = matches!(
                node,
                Node::Checks {
                    unevaluated: false,
                    ..
                }
            );
            k.one = !k.leaf && len == 1 && plain;
            k.none = len == 0 && plain;
        }
        for id in cyclic(&nodes, &self.out_resources) {
            // (Only `node`s guard: no shortcut past them.)
            kinds[id].cyclic = true;
            kinds[id].one = false;
            kinds[id].none = false;
        }
        let lean = lean_of(&kinds);
        Arc::new(Graph {
            nodes,
            resources: self.out_resources,
            dynamic: self.dynamic,
            kinds,
            lean,
        })
    }
}

pub(super) fn strip_fragment(uri: &str) -> &str {
    uri.split('#').next().unwrap_or(uri)
}

/// The keywords whose values are subschemas: one, a list, or a map.
fn subschemas(draft: Draft, object: &Map) -> Vec<(String, &Value)> {
    let mut out = Vec::new();
    for (key, value) in object {
        let single = matches!(
            key.as_str(),
            "additionalItems"
                | "additionalProperties"
                | "not"
                | "propertyNames"
                | "contains"
                | "if"
                | "then"
                | "else"
        ) || (draft >= Draft::D2019
            && matches!(
                key.as_str(),
                "unevaluatedItems" | "unevaluatedProperties" | "contentSchema"
            ));
        let list = matches!(key.as_str(), "allOf" | "anyOf" | "oneOf")
            || (draft == Draft::D2020 && key == "prefixItems");
        let map = matches!(
            key.as_str(),
            "properties" | "patternProperties" | "definitions"
        ) || (draft >= Draft::D2019
            && matches!(key.as_str(), "$defs" | "dependentSchemas"));
        if single || (key == "items" && value.is_object() || key == "items" && value.is_boolean()) {
            out.push((format!("/{}", escape(key)), value));
        } else if list || (key == "items" && value.is_array() && draft < Draft::D2020) {
            for (i, v) in value.as_array().into_iter().flatten().enumerate() {
                out.push((format!("/{}/{i}", escape(key)), v));
            }
        } else if map || key == "dependencies" {
            for (name, v) in value.as_object().into_iter().flatten() {
                if v.is_object() || v.is_boolean() {
                    out.push((format!("/{}/{}", escape(key), escape(name)), v));
                }
            }
        }
    }
    out
}

/// A JSON pointer token, escaped.
pub(super) fn escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

impl Compiler<'_> {
    /// A document, its `$id`s and anchors recorded if it is a schema (a
    /// document that is not has its subschemas' recorded as they are used).
    pub(super) fn add_document(
        &mut self,
        uri: &str,
        doc: Arc<Value>,
        draft: Draft,
        schema: bool,
    ) -> anyhow::Result<()> {
        self.docs.insert(uri.to_string(), Doc::Whole(doc.clone()));
        if schema {
            self.indexed.insert(
                &Location {
                    doc: uri.into(),
                    pointer: String::new(),
                },
                (),
            );
            self.index(uri, &doc, "", uri, draft)?;
        }
        self.resources.entry(uri.to_string()).or_insert((
            Location {
                doc: uri.into(),
                pointer: String::new(),
            },
            draft,
        ));
        Ok(())
    }

    /// Record the resources and anchors of the schema at `pointer`.
    fn index(
        &mut self,
        doc: &str,
        schema: &Value,
        pointer: &str,
        base: &str,
        draft: Draft,
    ) -> anyhow::Result<()> {
        let Some(object) = schema.as_object() else {
            return Ok(());
        };
        let draft = self.dialect(schema, draft);
        let here = Location {
            doc: doc.into(),
            pointer: pointer.into(),
        };
        if let Some(uri) = object.get("$schema").and_then(Value::as_str)
            && let Some((_, validation, formats)) =
                self.metaschemas.get(strip_fragment(uri)).copied()
        {
            if !validation {
                self.no_validation.insert(&here, ());
            }
            if formats {
                self.format_assertion.insert(&here, ());
            }
        }
        let mut base = base.to_string();
        let has_ref = object.contains_key("$ref") && draft <= Draft::D7;
        if !has_ref && let Some(id) = object.get(draft.id_keyword()).and_then(Value::as_str) {
            let uri = resolve(&base, id)?;
            match uri.split_once('#') {
                // A draft 4 to 7 `$id: "#name"`: an anchor.
                Some((resource, name)) if !name.is_empty() && draft <= Draft::D7 => {
                    self.anchors
                        .insert((resource.to_string(), name.to_string()), here.clone());
                }
                _ => {
                    base = strip_fragment(&uri).to_string();
                    self.resources.insert(base.clone(), (here.clone(), draft));
                    self.ids.insert(&here, base.clone());
                }
            }
        }
        if draft >= Draft::D2019 {
            if let Some(name) = object.get("$anchor").and_then(Value::as_str) {
                self.anchors
                    .insert((base.clone(), name.to_string()), here.clone());
            }
            if let Some(name) = object.get("$dynamicAnchor").and_then(Value::as_str)
                && draft == Draft::D2020
            {
                self.anchors
                    .insert((base.clone(), name.to_string()), here.clone());
                self.dynamic_anchors
                    .insert((base.clone(), name.to_string()), here.clone());
            }
        }
        for (suffix, sub) in subschemas(draft, object) {
            self.index(doc, sub, &format!("{pointer}{suffix}"), &base, draft)?;
        }
        Ok(())
    }

    /// The location a reference (absolute, maybe with a fragment) names.
    fn locate(&mut self, uri: &str) -> anyhow::Result<(Location, Draft)> {
        let (resource, fragment) = match uri.split_once('#') {
            Some((r, f)) => (r, f),
            None => (uri, ""),
        };
        if !self.resources.contains_key(resource) {
            let loader = self
                .loader
                .with_context(|| format!("cannot resolve {uri}"))?;
            let doc = loader(resource).with_context(|| format!("cannot resolve {uri}"))?;
            let draft = self.dialect(&doc, Draft::D2020);
            self.add_document(resource, Arc::new(doc), draft, true)?;
        }
        let fragment = unescape(fragment).context("bad escapes in a reference")?;
        if fragment.is_empty() || fragment.starts_with('/') {
            let (at, draft) = self.resources[resource].clone();
            let location = Location {
                doc: at.doc,
                pointer: format!("{}{fragment}", at.pointer),
            };
            ensure!(self.exists(&location), "reference {uri} points at nothing");
            self.ensure_indexed(&location, draft)?;
            Ok((location, draft))
        } else {
            let at = self
                .anchors
                .get(&(resource.to_string(), fragment.clone()))
                .cloned()
                .with_context(|| format!("reference {uri}: no such anchor"))?;
            let draft = self.draft_at(&at);
            Ok((at, draft))
        }
    }

    /// Record the `$id`s and anchors of the subschema at `at`, unless it is
    /// in a subtree recorded already.
    pub(super) fn ensure_indexed(&mut self, at: &Location, draft: Draft) -> anyhow::Result<()> {
        if self.indexed.within(at) {
            return Ok(());
        }
        self.indexed.insert(at, ());
        let (doc, rest) = self.at(at).context("schema location missing")?;
        let schema = doc.pointer(&rest).context("schema location missing")?;
        let base = self.base_of(at);
        self.index(&at.doc, schema, &at.pointer, &base, draft)
    }

    /// The value at a location: a document or subtree read, and the
    /// pointer in it (reading the subtree there if need be).
    fn at(&mut self, at: &Location) -> Option<(Arc<Value>, String)> {
        match self.docs.get_mut(&at.doc)? {
            Doc::Whole(doc) => Some((doc.clone(), at.pointer.clone())),
            Doc::Parts { source, parts } => {
                // In a subtree read already?
                let mut pointer = at.pointer.as_str();
                loop {
                    if let Some(part) = parts.get(pointer) {
                        return Some((part.clone(), at.pointer[pointer.len()..].to_string()));
                    }
                    match pointer.rfind('/') {
                        Some(cut) => pointer = &pointer[..cut],
                        None => break,
                    }
                }
                let part = Arc::new(Value::from(json::serde_pointer(source, &at.pointer)?));
                parts.insert(at.pointer.clone(), part.clone());
                Some((part, String::new()))
            }
        }
    }

    /// Whether there is a value at a location.
    pub(super) fn exists(&self, at: &Location) -> bool {
        match self.docs.get(&at.doc) {
            Some(Doc::Whole(doc)) => doc.pointer(&at.pointer).is_some(),
            Some(Doc::Parts { source, .. }) => json::serde_pointer(source, &at.pointer).is_some(),
            None => false,
        }
    }

    /// The draft in effect at a location (its resource's).
    fn draft_at(&self, at: &Location) -> Draft {
        self.resources
            .values()
            .filter(|(l, _)| l.doc == at.doc && at.pointer.starts_with(&l.pointer))
            .max_by_key(|(l, _)| l.pointer.len())
            .map_or(Draft::D2020, |(_, d)| *d)
    }

    fn resource_id(&mut self, uri: &str) -> usize {
        if let Some(id) = self.resource_ids.get(uri) {
            return *id;
        }
        self.out_resources.push(Resource::default());
        let id = self.out_resources.len() - 1;
        self.resource_ids.insert(uri.into(), id);
        id
    }

    /// The node of the subschema at `at`, compiled once.
    pub(super) fn node(
        &mut self,
        at: &Location,
        base: &str,
        draft: Draft,
    ) -> anyhow::Result<NodeId> {
        if let Some(id) = self.compiled.get(at) {
            return Ok(*id);
        }
        let id = self.nodes.len();
        self.nodes.push(None);
        self.compiled.insert(at.clone(), id);
        let (doc, rest) = self.at(at).context("schema location missing")?;
        let schema = doc.pointer(&rest).context("schema location missing")?;
        let node = self
            .build(schema, at, base, draft, id)
            .with_context(|| format!("schema at #{}", at.pointer))?;
        self.nodes[id] = Some(node);
        Ok(id)
    }

    fn build(
        &mut self,
        schema: &Value,
        at: &Location,
        base: &str,
        draft: Draft,
        id: NodeId,
    ) -> anyhow::Result<Node> {
        let object = match schema {
            // (Draft 4 allows booleans only for additionalProperties and
            // additionalItems; they mean the same everywhere.)
            Value::Bool(b) => return Ok(Node::Bool(*b)),
            Value::Object(o) => o,
            _ => bail!("a schema must be an object or a boolean"),
        };
        let draft = self.dialect(schema, draft);
        let validation = !self.no_validation.within(at);
        let assert_formats = draft <= Draft::D7 || self.format_assertion.within(at);
        let mut base = base.to_string();
        let only_ref = object.contains_key("$ref") && draft <= Draft::D7;
        if !only_ref && let Some(own) = object.get(draft.id_keyword()).and_then(Value::as_str) {
            let uri = resolve(&base, own)?;
            if !(draft <= Draft::D7 && uri.split_once('#').is_some_and(|(_, f)| !f.is_empty())) {
                base = strip_fragment(&uri).to_string();
            }
        }
        let resource = self.resource_id(&base);
        if self.out_resources[resource].root.is_none()
            && self.resources.get(&base).is_some_and(|(l, _)| l == at)
        {
            self.out_resources[resource].root = Some(id);
            if draft == Draft::D2019 && object.get("$recursiveAnchor") == Some(&Value::Bool(true)) {
                self.out_resources[resource].recursive = true;
            }
        }
        if draft == Draft::D2020
            && let Some(name) = object.get("$dynamicAnchor").and_then(Value::as_str)
        {
            self.out_resources[resource]
                .dynamic
                .push((name.to_string(), id));
        }
        let sub = |c: &mut Self, suffix: &str| -> anyhow::Result<NodeId> {
            let at = Location {
                doc: at.doc.clone(),
                pointer: format!("{}{suffix}", at.pointer),
            };
            c.node(&at, &base, draft)
        };
        let mut checks = Vec::new();
        let number = |v: &Value, key: &str| -> anyhow::Result<Value> {
            ensure!(v.is_number(), "{key} must be a number");
            Ok(v.clone())
        };
        let count = |v: &Value, key: &str| -> anyhow::Result<u64> {
            v.as_u64()
                .or_else(|| {
                    v.as_f64()
                        .filter(|f| *f >= 0.0 && f.fract() == 0.0)
                        .map(|f| f as u64)
                })
                .with_context(|| format!("{key} must be a non-negative integer"))
        };
        let strings = |v: &Value, key: &str| -> anyhow::Result<Vec<String>> {
            v.as_array()
                .with_context(|| format!("{key} must be an array of strings"))?
                .iter()
                .map(|s| {
                    s.as_str()
                        .map(str::to_string)
                        .with_context(|| format!("{key} must be an array of strings"))
                })
                .collect()
        };
        if let Some(target) = object.get("$ref") {
            let target = target.as_str().context("$ref must be a string")?;
            let uri = resolve(&base, target)?;
            let (location, target_draft) = self.locate(&uri)?;
            let target_base = self.base_of(&location);
            let node = self.node(&location, &target_base, target_draft)?;
            checks.push(Check::Ref(node));
            if only_ref {
                return Ok(Node::Checks {
                    resource,
                    checks,
                    unevaluated: false,
                });
            }
        }
        if draft == Draft::D2020
            && let Some(target) = object.get("$dynamicRef")
        {
            let target = target.as_str().context("$dynamicRef must be a string")?;
            let uri = resolve(&base, target)?;
            let (location, target_draft) = self.locate(&uri)?;
            let target_base = self.base_of(&location);
            let node = self.node(&location, &target_base, target_draft)?;
            // Dynamic only if the static target is a dynamic anchor of the
            // name (in its own resource).
            let resource = self
                .ids
                .get(&location.doc, &location.pointer)
                .cloned()
                .unwrap_or(target_base);
            let name = uri.split_once('#').map(|(_, f)| f.to_string()).filter(|f| {
                !f.is_empty()
                    && !f.starts_with('/')
                    && self
                        .dynamic_anchors
                        .contains_key(&(resource.clone(), f.clone()))
            });
            checks.push(Check::DynamicRef {
                target: node,
                name,
                recursive: false,
            });
            self.dynamic = true;
        }
        if draft == Draft::D2019
            && let Some(target) = object.get("$recursiveRef")
        {
            let target = target.as_str().context("$recursiveRef must be a string")?;
            let uri = resolve(&base, target)?;
            let (location, target_draft) = self.locate(&uri)?;
            let target_base = self.base_of(&location);
            let node = self.node(&location, &target_base, target_draft)?;
            checks.push(Check::DynamicRef {
                target: node,
                name: None,
                recursive: true,
            });
            self.dynamic = true;
        }
        for (key, value) in object {
            let validation_keyword = matches!(
                key.as_str(),
                "type"
                    | "enum"
                    | "const"
                    | "multipleOf"
                    | "maximum"
                    | "exclusiveMaximum"
                    | "minimum"
                    | "exclusiveMinimum"
                    | "maxLength"
                    | "minLength"
                    | "pattern"
                    | "maxItems"
                    | "minItems"
                    | "uniqueItems"
                    | "maxProperties"
                    | "minProperties"
                    | "required"
                    | "dependentRequired"
            );
            if validation_keyword && !validation {
                continue;
            }
            match key.as_str() {
                "type" => {
                    let names: Vec<&str> = match value {
                        Value::String(s) => vec![s.as_str()],
                        Value::Array(a) => a
                            .iter()
                            .map(|v| v.as_str().context("type must name types"))
                            .collect::<anyhow::Result<_>>()?,
                        _ => bail!("type must be a string or an array"),
                    };
                    let types: Vec<Type> = names
                        .iter()
                        .map(|n| {
                            Ok(match *n {
                                "null" => Type::Null,
                                "boolean" => Type::Boolean,
                                "object" => Type::Object,
                                "array" => Type::Array,
                                "number" => Type::Number,
                                "integer" => Type::Integer,
                                "string" => Type::String,
                                other => bail!("unknown type {other}"),
                            })
                        })
                        .collect::<anyhow::Result<_>>()?;
                    let mask = types.iter().fold(0, |m, t| {
                        m | match t {
                            Type::Null => NULL,
                            Type::Boolean => BOOLEAN,
                            Type::Object => OBJECT,
                            Type::Array => ARRAY,
                            Type::Number => NUMBER | INTEGER | INTEGER_LITERAL,
                            Type::String => STRING,
                            // 1.0 is an integer from draft 6 on.
                            Type::Integer if draft >= Draft::D6 => INTEGER | INTEGER_LITERAL,
                            Type::Integer => INTEGER_LITERAL,
                        }
                    });
                    checks.push(Check::Types { types, mask });
                }
                "enum" => checks.push(Check::Enum(
                    value.as_array().context("enum must be an array")?.clone(),
                )),
                "const" if draft >= Draft::D6 => checks.push(Check::Const(value.clone())),
                "multipleOf" => {
                    ensure!(
                        matches!(value, Value::Number(m) if m.is_positive()),
                        "multipleOf must be positive"
                    );
                    checks.push(Check::MultipleOf(value.clone()));
                }
                "maximum" => {
                    let exclusive = draft == Draft::D4
                        && object.get("exclusiveMaximum") == Some(&Value::Bool(true));
                    checks.push(Check::Maximum(number(value, key)?, exclusive));
                }
                "minimum" => {
                    let exclusive = draft == Draft::D4
                        && object.get("exclusiveMinimum") == Some(&Value::Bool(true));
                    checks.push(Check::Minimum(number(value, key)?, exclusive));
                }
                "exclusiveMaximum" if draft >= Draft::D6 => {
                    checks.push(Check::Maximum(number(value, key)?, true))
                }
                "exclusiveMinimum" if draft >= Draft::D6 => {
                    checks.push(Check::Minimum(number(value, key)?, true))
                }
                "maxLength" => checks.push(Check::MaxLength(count(value, key)?)),
                "minLength" => checks.push(Check::MinLength(count(value, key)?)),
                "pattern" => checks.push(Check::Pattern(
                    self.pattern(value.as_str().context("pattern must be a string")?)?,
                )),
                "format" if assert_formats => {
                    if let Some(format) =
                        format(value.as_str().context("format must be a string")?, draft)
                    {
                        checks.push(Check::Format(format));
                    }
                }
                "items" => match value {
                    Value::Array(list) if draft < Draft::D2020 => {
                        let nodes = (0..list.len())
                            .map(|i| sub(self, &format!("/items/{i}")))
                            .collect::<anyhow::Result<Vec<_>>>()?;
                        let len = nodes.len();
                        checks.push(Check::Prefix(nodes));
                        if let Some(additional) = object.get("additionalItems") {
                            let _ = additional;
                            checks.push(Check::Items {
                                from: len,
                                schema: sub(self, "/additionalItems")?,
                            });
                        }
                    }
                    _ => {
                        let from = if draft == Draft::D2020 {
                            object
                                .get("prefixItems")
                                .and_then(Value::as_array)
                                .map_or(0, Vec::len)
                        } else {
                            0
                        };
                        checks.push(Check::Items {
                            from,
                            schema: sub(self, "/items")?,
                        });
                    }
                },
                "prefixItems" if draft == Draft::D2020 => {
                    let list = value.as_array().context("prefixItems must be an array")?;
                    let nodes = (0..list.len())
                        .map(|i| sub(self, &format!("/prefixItems/{i}")))
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    checks.push(Check::Prefix(nodes));
                }
                "contains" if draft >= Draft::D6 => {
                    let (min, max) = if draft >= Draft::D2019 {
                        (
                            object
                                .get("minContains")
                                .map(|v| count(v, "minContains"))
                                .transpose()?
                                .unwrap_or(1),
                            object
                                .get("maxContains")
                                .map(|v| count(v, "maxContains"))
                                .transpose()?,
                        )
                    } else {
                        (1, None)
                    };
                    checks.push(Check::Contains {
                        schema: sub(self, "/contains")?,
                        min,
                        max,
                        annotates: draft == Draft::D2020,
                    });
                }
                "contentEncoding" | "contentMediaType" if draft <= Draft::D7 => {
                    let base64 = object
                        .get("contentEncoding")
                        .and_then(Value::as_str)
                        .is_some_and(|e| e.eq_ignore_ascii_case("base64"));
                    let json = object
                        .get("contentMediaType")
                        .and_then(Value::as_str)
                        .is_some_and(|m| m.eq_ignore_ascii_case("application/json"));
                    // Once, for whichever of the two comes first.
                    if (base64 || json)
                        && !checks.iter().any(|c| matches!(c, Check::Content { .. }))
                    {
                        checks.push(Check::Content { base64, json });
                    }
                }
                "maxItems" => checks.push(Check::MaxItems(count(value, key)?)),
                "minItems" => checks.push(Check::MinItems(count(value, key)?)),
                "uniqueItems" => {
                    if value.as_bool().context("uniqueItems must be a boolean")? {
                        checks.push(Check::Unique);
                    }
                }
                "properties" => {
                    let map = value.as_object().context("properties must be an object")?;
                    let nodes = map
                        .keys()
                        .map(|name| {
                            Ok((
                                name.clone(),
                                sub(self, &format!("/properties/{}", escape(name)))?,
                            ))
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    let names = Names::new(nodes.iter().map(|(n, _)| n.clone()).collect());
                    checks.push(Check::Properties(nodes, names));
                }
                "patternProperties" => {
                    let map = value
                        .as_object()
                        .context("patternProperties must be an object")?;
                    let nodes = map
                        .keys()
                        .map(|p| {
                            Ok((
                                self.pattern(p)?,
                                sub(self, &format!("/patternProperties/{}", escape(p)))?,
                            ))
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    checks.push(Check::PatternProperties(nodes));
                }
                "additionalProperties" => {
                    let named = object
                        .get("properties")
                        .and_then(Value::as_object)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                    let patterns = object
                        .get("patternProperties")
                        .and_then(Value::as_object)
                        .map(|m| {
                            m.keys()
                                .map(|p| self.pattern(p))
                                .collect::<anyhow::Result<Vec<_>>>()
                        })
                        .transpose()?
                        .unwrap_or_default();
                    checks.push(Check::Additional {
                        schema: sub(self, "/additionalProperties")?,
                        named,
                        patterns,
                    });
                }
                "required" if draft >= Draft::D4 => {
                    checks.push(Check::Required(strings(value, key)?))
                }
                "dependentRequired" if draft >= Draft::D2019 => {
                    let map = value
                        .as_object()
                        .context("dependentRequired must be an object")?;
                    let deps = map
                        .iter()
                        .map(|(k, v)| Ok((k.clone(), strings(v, key)?)))
                        .collect::<anyhow::Result<_>>()?;
                    checks.push(Check::DependentRequired(deps));
                }
                "dependentSchemas" if draft >= Draft::D2019 => {
                    let map = value
                        .as_object()
                        .context("dependentSchemas must be an object")?;
                    let deps = map
                        .keys()
                        .map(|k| {
                            Ok((
                                k.clone(),
                                sub(self, &format!("/dependentSchemas/{}", escape(k)))?,
                            ))
                        })
                        .collect::<anyhow::Result<_>>()?;
                    checks.push(Check::DependentSchemas(deps));
                }
                // (Kept after draft 7, which split it in two, as implementations
                // may: it only adds checks.)
                "dependencies" => {
                    let map = value
                        .as_object()
                        .context("dependencies must be an object")?;
                    let mut required = Vec::new();
                    let mut schemas = Vec::new();
                    for (k, v) in map {
                        if v.is_array() {
                            required.push((k.clone(), strings(v, key)?));
                        } else {
                            schemas.push((
                                k.clone(),
                                sub(self, &format!("/dependencies/{}", escape(k)))?,
                            ));
                        }
                    }
                    checks.push(Check::DependentRequired(required));
                    checks.push(Check::DependentSchemas(schemas));
                }
                "propertyNames" if draft >= Draft::D6 => {
                    checks.push(Check::PropertyNames(sub(self, "/propertyNames")?))
                }
                "maxProperties" => checks.push(Check::MaxProperties(count(value, key)?)),
                "minProperties" => checks.push(Check::MinProperties(count(value, key)?)),
                "allOf" | "anyOf" | "oneOf" => {
                    let list = value
                        .as_array()
                        .filter(|l| !l.is_empty())
                        .with_context(|| format!("{key} must be a non-empty array"))?;
                    let nodes = (0..list.len())
                        .map(|i| sub(self, &format!("/{key}/{i}")))
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    checks.push(match key.as_str() {
                        "allOf" => Check::AllOf(nodes),
                        "anyOf" => Check::AnyOf(nodes),
                        _ => Check::OneOf(nodes),
                    });
                }
                "not" => checks.push(Check::Not(sub(self, "/not")?)),
                "if" if draft >= Draft::D7 => {
                    let then = object.get("then").map(|_| sub(self, "/then")).transpose()?;
                    let otherwise = object.get("else").map(|_| sub(self, "/else")).transpose()?;
                    checks.push(Check::If {
                        test: sub(self, "/if")?,
                        then,
                        otherwise,
                    });
                }
                "unevaluatedItems" if draft >= Draft::D2019 => {
                    checks.push(Check::UnevaluatedItems(sub(self, "/unevaluatedItems")?));
                }
                "unevaluatedProperties" if draft >= Draft::D2019 => {
                    checks.push(Check::UnevaluatedProperties(sub(
                        self,
                        "/unevaluatedProperties",
                    )?));
                }
                // Compile the definitions too, so their errors show at load.
                "$defs" | "definitions" => {
                    for name in value
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(k, _)| k.clone())
                        .collect::<Vec<_>>()
                    {
                        sub(self, &format!("/{key}/{}", escape(&name)))?;
                    }
                }
                _ => {}
            }
        }
        // Unevaluated keywords last: they see what the others evaluated.
        let unevaluated = |c: &Check| {
            matches!(
                c,
                Check::UnevaluatedItems(_) | Check::UnevaluatedProperties(_)
            )
        };
        checks.sort_by_key(unevaluated);
        Ok(Node::Checks {
            resource,
            unevaluated: checks.iter().any(unevaluated),
            checks,
        })
    }

    /// The draft of a schema: its `$schema`'s (a draft's, or a custom
    /// meta-schema's, loaded), else `inherited`.
    pub(super) fn dialect(&mut self, schema: &Value, inherited: Draft) -> Draft {
        let Some(uri) = schema.get("$schema").and_then(Value::as_str) else {
            return inherited;
        };
        if let Some(draft) = Draft::from_uri(uri) {
            return draft;
        }
        self.metaschema(uri, 0)
            .map_or(inherited, |(draft, ..)| draft)
    }

    /// A custom meta-schema's draft, whether it has the validation
    /// vocabulary (none listed: it has all of its draft's) and the
    /// format-assertion one.
    fn metaschema(&mut self, uri: &str, depth: usize) -> Option<(Draft, bool, bool)> {
        let uri = strip_fragment(uri).to_string();
        if let Some(known) = self.metaschemas.get(&uri) {
            return Some(*known);
        }
        if depth > 4 {
            return None;
        }
        let doc = (self.loader?)(&uri).ok()?;
        let draft = match doc.get("$schema").and_then(Value::as_str) {
            Some(parent) => Draft::from_uri(parent)
                .or_else(|| self.metaschema(parent, depth + 1).map(|(d, ..)| d))?,
            None => Draft::D2020,
        };
        let vocabularies = doc.get("$vocabulary").and_then(Value::as_object);
        let validation =
            vocabularies.is_none_or(|v| v.keys().any(|v| v.ends_with("/vocab/validation")));
        let formats =
            vocabularies.is_some_and(|v| v.keys().any(|v| v.ends_with("/vocab/format-assertion")));
        self.metaschemas.insert(uri, (draft, validation, formats));
        Some((draft, validation, formats))
    }

    /// The base URI a location's own `$id` resolves against: that of the
    /// innermost resource around it (not counting itself), else its
    /// document's.
    pub(super) fn base_of(&self, at: &Location) -> String {
        if let Some(ids) = self.ids.0.get(&at.doc) {
            let mut pointer = at.pointer.as_str();
            while let Some(cut) = pointer.rfind('/') {
                pointer = &pointer[..cut];
                if let Some(uri) = ids.get(pointer) {
                    return uri.clone();
                }
            }
        }
        at.doc.clone()
    }
}

/// The format `name` names, if the schema's draft defines it: any other
/// is unknown, and passes (as the specification has it, and the
/// `jsonschema` crate did).
fn format(name: &str, draft: Draft) -> Option<Format> {
    // The draft that brought each in.
    let (format, since) = match name {
        "date-time" => (Format::DateTime, Draft::D4),
        "email" => (Format::Email, Draft::D4),
        "hostname" => (
            Format::Hostname {
                idna: draft >= Draft::D7,
            },
            Draft::D4,
        ),
        "ipv4" => (Format::Ipv4, Draft::D4),
        "ipv6" => (Format::Ipv6, Draft::D4),
        "uri" => (Format::Uri, Draft::D4),
        "uri-reference" => (Format::UriReference, Draft::D6),
        "uri-template" => (Format::UriTemplate, Draft::D6),
        "json-pointer" => (Format::JsonPointer, Draft::D6),
        "date" => (Format::Date, Draft::D7),
        "time" => (Format::Time, Draft::D7),
        "idn-hostname" => (Format::IdnHostname, Draft::D7),
        "idn-email" => (Format::IdnEmail, Draft::D7),
        "iri" => (Format::Iri, Draft::D7),
        "iri-reference" => (Format::IriReference, Draft::D7),
        "regex" => (Format::Regex, Draft::D7),
        "relative-json-pointer" => (Format::RelativeJsonPointer, Draft::D7),
        "uuid" => (Format::Uuid, Draft::D2019),
        "duration" => (Format::Duration, Draft::D2019),
        _ => return None,
    };
    (draft >= since).then_some(format)
}
