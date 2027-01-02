//! A field's semantic kind from the operator's contract (#196): what
//! `@detectSemantic kind=` would say, read off the OpenAPI description, so
//! that the built-in rules judge a documented code or HTML field as one.
//!
//! Only the contract decides: the gateway sets `TX:wafi_api_kinds` to a key
//! of the matched operation's declared fields, and the rules generated here
//! ([`seclang`]) take those fields out of 210002 and inspect them again with
//! their kind. The key names the fields and kinds, not the operation, so
//! rules older than a contract edit can only miss a relaxation, never apply
//! one the contract no longer makes.

use std::collections::BTreeMap;
use std::fmt::Write;

use anyhow::{bail, ensure};
use wafi_common::json::Value;
use wafi_common::sha256::Sha256;

/// Schema levels read for body fields.
const MAX_DEPTH: usize = 8;
/// Schema nodes read for one request body.
const MAX_NODES: usize = 512;
/// Declared fields one operation may have.
const MAX_FIELDS: usize = 128;
/// The generated rules' ids.
pub(crate) const RULE_IDS: std::ops::Range<u32> = 9_500_000..9_600_000;
/// The variable the gateway sets to the operation's key, and the name the
/// key travels under with the request's other values to the WAF's body
/// phase.
pub(crate) const TX_KINDS: &str = "wafi_api_kinds";
pub(crate) const VALUE_NAME: &str = "TX:wafi_api_kinds";
/// The generated rules' tag.
pub(crate) const TAG: &str = "wafi-api-kind";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Code,
    RichText,
    Url,
    QueryDsl,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::RichText => "richtext",
            Self::Url => "url",
            Self::QueryDsl => "querydsl",
        }
    }

    /// Whether the kind lowers findings (`url` only adds one).
    pub fn relaxes(self) -> bool {
        !matches!(self, Self::Url)
    }
}

/// A declared field: a query parameter, or a value of a JSON request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldKind {
    /// `query.q`, `body.items[].text`; `body.filter.**` covers what is
    /// inside too.
    pub field: String,
    pub kind: Kind,
    pub(crate) in_body: bool,
    /// The `ARGS` selections that are it: names, or a pattern.
    targets: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Segment {
    Name(String),
    Item,
}

/// A name the rules can be written with: anything else keeps the plain
/// reading.
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// `x-wafi-kind`, when written: `Some(None)` for `plain`.
fn declared(node: &Value) -> anyhow::Result<Option<Option<Kind>>> {
    let value = &node["x-wafi-kind"];
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(match value.as_str() {
        Some("plain") => None,
        Some("code") => Some(Kind::Code),
        Some("richtext") => Some(Kind::RichText),
        Some("url") => Some(Kind::Url),
        Some("querydsl") => Some(Kind::QueryDsl),
        _ => bail!("x-wafi-kind must be plain, code, richtext, url or querydsl, not {value}"),
    }))
}

/// The kind a string's media type or format says.
fn inferred(schema: &Value) -> Option<Kind> {
    let type_allows_string = match &schema["type"] {
        Value::String(t) => t == "string",
        Value::Array(types) => types.iter().any(|t| t == "string"),
        _ => true,
    };
    if !type_allows_string {
        return None;
    }
    if let Some(media) = schema["contentMediaType"].as_str() {
        let media = media
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if media == "text/markdown" || media.starts_with("text/x-") {
            return Some(Kind::Code);
        }
        if media == "text/html" {
            return Some(Kind::RichText);
        }
    }
    matches!(schema["format"].as_str(), Some("uri" | "uri-reference")).then_some(Kind::Url)
}

/// A query parameter's kind; `resolve` follows a `$ref`.
pub(super) fn query_param<'a>(
    name: &str,
    param: &'a Value,
    schema: &'a Value,
    resolve: impl Fn(&'a Value) -> &'a Value,
) -> anyhow::Result<Option<FieldKind>> {
    let items = (schema["type"] == "array").then(|| resolve(&schema["items"]));
    let mut kind = match declared(param)? {
        Some(kind) => Some(kind),
        None => declared(schema)?,
    };
    if kind.is_none()
        && let Some(items) = items
    {
        kind = declared(items)?;
    }
    let kind = match kind {
        Some(explicit) => explicit,
        None => inferred(items.unwrap_or(schema)),
    };
    Ok(match kind {
        Some(kind) if plain_name(name) => Some(FieldKind {
            field: format!("query.{name}"),
            kind,
            in_body: false,
            targets: vec![name.to_string()],
        }),
        _ => None,
    })
}

/// What the schema walk found at one place: an explicit kind beats an
/// inferred one, and two that disagree leave it plain.
#[derive(Clone, Copy)]
struct Found {
    explicit: bool,
    kind: Option<Kind>,
}

struct Walk<R> {
    resolve: R,
    nodes: usize,
    path: Vec<Segment>,
    found: BTreeMap<(Vec<Segment>, bool), Found>,
}

impl<R> Walk<R> {
    fn record(&mut self, explicit: bool, kind: Option<Kind>, subtree: bool) {
        if self.path.is_empty() {
            return;
        }
        let new = Found { explicit, kind };
        self.found
            .entry((self.path.clone(), subtree))
            .and_modify(|old| {
                if explicit && !old.explicit {
                    *old = new;
                } else if explicit == old.explicit && old.kind != kind {
                    old.kind = None;
                }
            })
            .or_insert(new);
    }

    fn node<'a>(&mut self, schema: &'a Value, depth: usize) -> anyhow::Result<()>
    where
        R: Fn(&'a Value) -> &'a Value,
    {
        if depth > MAX_DEPTH || self.nodes >= MAX_NODES {
            return Ok(());
        }
        self.nodes += 1;
        let schema = (self.resolve)(schema);
        if let Some(kind) = declared(schema)? {
            // On an object or an array it covers everything inside.
            let inside = schema["properties"].is_object()
                || !schema["items"].is_null()
                || matches!(schema["type"].as_str(), Some("object" | "array"));
            self.record(true, kind, inside);
            return Ok(());
        }
        if let Some(kind) = inferred(schema) {
            self.record(false, Some(kind), false);
        }
        // Every `allOf` member holds; which of `anyOf` or `oneOf` does is the
        // value's choice, so those declare nothing.
        for member in schema["allOf"].as_array().into_iter().flatten() {
            self.node(member, depth + 1)?;
        }
        if let Some(properties) = schema["properties"].as_object() {
            for (name, property) in properties.iter() {
                if plain_name(name) {
                    self.path.push(Segment::Name(name.clone()));
                    self.node(property, depth + 1)?;
                    self.path.pop();
                }
            }
        }
        if !schema["items"].is_null() {
            self.path.push(Segment::Item);
            self.node(&schema["items"], depth + 1)?;
            self.path.pop();
        }
        Ok(())
    }
}

/// The argument names of a body value's path, as the gateway's JSON body
/// processor writes them (`SecJsonArgNames V2`): no index, an array's items
/// under its own name again (`sections.sections.text`), a top-level array's
/// under `array`.
fn body_field(path: &[Segment], subtree: bool, kind: Kind) -> FieldKind {
    let mut field = String::from("body");
    let mut names: Vec<&str> = Vec::new();
    for segment in path {
        match segment {
            Segment::Name(n) => {
                let _ = write!(field, ".{n}");
                names.push(n);
            }
            Segment::Item => {
                field.push_str("[]");
                if names.is_empty() {
                    names.push("array");
                }
                names.push(names[names.len() - 1]);
            }
        }
    }
    let mut targets = vec![names.join(".")];
    if subtree {
        field.push_str(".**");
        targets.push(format!("/^{}[.]/", names.join("[.]")));
    }
    FieldKind {
        field,
        kind,
        in_body: true,
        targets,
    }
}

/// The declared values of a JSON request body's schema.
pub(super) fn body_fields<'a>(
    schema: &'a Value,
    resolve: impl Fn(&'a Value) -> &'a Value,
) -> anyhow::Result<Vec<FieldKind>> {
    let mut walk = Walk {
        resolve,
        nodes: 0,
        path: Vec::new(),
        found: BTreeMap::new(),
    };
    walk.node(schema, 0)?;
    Ok(walk
        .found
        .into_iter()
        .filter_map(|((path, subtree), found)| Some(body_field(&path, subtree, found.kind?)))
        .collect())
}

/// Sorted, at most [`MAX_FIELDS`], and the key naming them.
pub(super) fn finish(mut fields: Vec<FieldKind>) -> anyhow::Result<(Vec<FieldKind>, String)> {
    ensure!(
        fields.len() <= MAX_FIELDS,
        "more than {MAX_FIELDS} fields with a declared kind"
    );
    fields.sort_by(|a, b| (&a.targets, a.kind).cmp(&(&b.targets, b.kind)));
    let key = if fields.is_empty() {
        String::new()
    } else {
        let mut hash = Sha256::new();
        for f in &fields {
            for target in &f.targets {
                hash.update(target);
                hash.update(b"\t");
            }
            hash.update(f.kind.as_str());
            hash.update(b"\n");
        }
        hash.finalize()[..12]
            .iter()
            .fold(String::new(), |mut key, b| {
                let _ = write!(key, "{b:02x}");
                key
            })
    };
    Ok((fields, key))
}

/// A chain: the operation's key, then `links` (targets and operator), the
/// actions of the last on it.
fn chain(out: &mut String, key: &str, head: &str, links: &[String], actions: &str) {
    let _ = writeln!(
        out,
        "SecRule TX:{TX_KINDS} \"@streq {key}\" \"{head},chain\""
    );
    let (last, before) = links.split_last().expect("a link");
    for link in before {
        let _ = writeln!(out, "  SecRule {link} \"t:none,chain\"");
    }
    let _ = writeln!(out, "  SecRule {last} \"{actions}\"");
}

/// Conditions under which a part's selections name only that part: nothing
/// of the query where the part is in the body, nothing of the body where it
/// is a query parameter (`ARGS` holds both under one name).
fn conditions(in_body: bool, part: &[&&FieldKind]) -> Vec<String> {
    let mut conditions = Vec::new();
    if in_body {
        conditions.push(r#"REQBODY_PROCESSOR "@streq JSON""#.to_string());
        conditions.push(r#"REQBODY_ERROR "@eq 0""#.to_string());
    }
    let other = if in_body { "ARGS_GET" } else { "ARGS_POST" };
    conditions.extend(
        part.iter()
            .flat_map(|f| &f.targets)
            .map(|t| format!(r#"&{other}:{t} "@eq 0""#)),
    );
    conditions
}

/// The rules for every operation's declared fields, ahead of semantic.conf's
/// 210002. Without `relax` (the floor) only what adds findings is kept.
pub(crate) fn seclang<'a>(
    operations: impl IntoIterator<Item = (&'a str, &'a [FieldKind])>,
    relax: bool,
) -> anyhow::Result<String> {
    let sets: BTreeMap<&str, Vec<&FieldKind>> = operations
        .into_iter()
        .filter_map(|(key, fields)| {
            let kept: Vec<_> = fields
                .iter()
                .filter(|f| relax || !f.kind.relaxes())
                .collect();
            (!kept.is_empty()).then_some((key, kept))
        })
        .collect();
    if sets.is_empty() {
        return Ok(String::new());
    }
    let mut ids = RULE_IDS;
    let mut next = || {
        ids.next()
            .ok_or_else(|| anyhow::anyhow!("too many declared field kinds"))
    };
    let mut out = String::from("# The API contracts' field kinds.\n");
    let _ = writeln!(
        out,
        "SecRule &TX:{TX_KINDS} \"@eq 0\" \"id:{},phase:2,pass,nolog,t:none,tag:'{TAG}',skipAfter:WAFI_API_KINDS_END\"",
        next()?
    );
    for (key, fields) in sets {
        for in_body in [false, true] {
            let part: Vec<_> = fields.iter().filter(|f| f.in_body == in_body).collect();
            if part.is_empty() {
                continue;
            }
            let conditions = conditions(in_body, &part);
            let ctls: Vec<String> = part
                .iter()
                .flat_map(|f| f.targets.iter().map(|t| (f.kind, t)))
                .flat_map(|(kind, t)| {
                    // A query document's operator keys are its own (210018).
                    let operators = (kind == Kind::QueryDsl)
                        .then(|| format!("ctl:ruleRemoveTargetById=210018;ARGS_NAMES:{t}"));
                    std::iter::once(format!("ctl:ruleRemoveTargetById=210002;ARGS:{t}"))
                        .chain(operators)
                })
                .collect();
            // `ctl:` on the last link, so only once every condition holds.
            chain(
                &mut out,
                key,
                &format!(
                    "id:{},phase:2,pass,nolog,t:none,tag:'wafi-semantic',tag:'{TAG}'",
                    next()?
                ),
                &conditions,
                &format!("t:none,{}", ctls.join(",")),
            );
            let mut by_kind: BTreeMap<Kind, Vec<String>> = BTreeMap::new();
            for f in part {
                by_kind
                    .entry(f.kind)
                    .or_default()
                    .extend(f.targets.iter().map(|t| format!("ARGS:{t}")));
            }
            for (kind, targets) in by_kind {
                let kind = kind.as_str();
                let mut links = conditions.clone();
                links.push(format!(
                    "{} \"@detectSemantic medium decode incomplete=match markdown kind={kind}\"",
                    targets.join("|")
                ));
                chain(
                    &mut out,
                    key,
                    &format!(
                        "id:{},phase:2,pass,log,t:none,\
                         msg:'Semantic inspection of a declared {kind} field: %{{TX.0}} (lang=%{{TX.1}} tier=%{{TX.2}})',\
                         logdata:'decode=%{{TX.3}} detail=%{{TX.4}}',\
                         tag:'wafi-semantic',tag:'{TAG}',tag:'attack-%{{TX.1}}'",
                        next()?
                    ),
                    &links,
                    "t:none,capture,setvar:'tx.semantic_%{TX.2}=%{TX.0}'",
                );
            }
        }
    }
    out.push_str("SecMarker WAFI_API_KINDS_END\n");
    Ok(out)
}
