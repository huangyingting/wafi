//! What the values of each learned field look like (#197): documentation
//! (Markdown) or editor HTML, counted per endpoint and field so the inventory
//! can **suggest** a semantic kind. Nothing is applied: only the operator's
//! contract or rules declare a kind, so no traffic can relax a field.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_semantic::{Config, Engine, Tier};

use super::{Kind, MiniHll};

/// Values shorter than this are never documentation.
const MIN_BYTES: usize = 120;
/// Words a documentation value has at least.
const MIN_WORDS: usize = 20;
/// The bytes of a value read for its shape and by the engine.
const MAX_READ: usize = 8 * 1024;
/// Fields counted per endpoint.
const MAX_FIELDS: usize = 32;
/// String values read from one body.
const MAX_VALUES: usize = 256;
/// Documentation values of a field the engine judges, to say what a kind
/// would stop refusing.
const MAX_JUDGED: u32 = 64;
/// Refusing constructs named per field.
const MAX_CONSTRUCTS: usize = 4;
/// A suggestion needs this many documentation values, from this many
/// distinct sources, being this share of the field's values.
pub(crate) const MIN_DOCUMENTS: u64 = 20;
pub(crate) const MIN_SOURCES: u64 = 5;
pub(crate) const MIN_SHARE_PERCENT: u64 = 80;

/// The default rules' reading of a parameter (semantic.conf, rule 210002).
static ENGINE: LazyLock<Engine> =
    LazyLock::new(|| Engine::new(Config::default().with_decode().with_markdown()));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    Markdown,
    Html,
}

/// The shape of a value, or `None` for one that is not documentation.
pub(crate) fn shape(value: &str) -> Option<Shape> {
    if value.len() < MIN_BYTES {
        return None;
    }
    let value = &value[..value.floor_char_boundary(MAX_READ)];
    let (mut words, mut prose) = (0usize, 0usize);
    for word in value.split_ascii_whitespace() {
        words += 1;
        let letters = word.chars().filter(|c| c.is_alphabetic()).count();
        prose += usize::from(letters * 2 > word.chars().count());
    }
    if words < MIN_WORDS || prose * 10 < words * 6 {
        return None;
    }
    let lower = value.to_ascii_lowercase();
    let tags: usize = [
        "<p>", "<p ", "<div", "<h1", "<h2", "<h3", "<ul", "<ol", "<li", "<br", "<strong", "<em>",
        "<a href",
    ]
    .iter()
    .map(|tag| lower.matches(tag).count())
    .sum();
    if tags >= 3 {
        return Some(Shape::Html);
    }
    let (mut strong, mut weak) = (0usize, 0usize);
    for line in value.lines() {
        let line = line.trim_start();
        let hashes = line.len() - line.trim_start_matches('#').len();
        if line.starts_with("```") || (1..=6).contains(&hashes) && line[hashes..].starts_with(' ') {
            strong += 1;
        }
        if line.matches('`').count() >= 2 {
            strong += 1;
        }
        if line.starts_with("- ") || line.starts_with("* ") || line.starts_with("1. ") {
            weak += 1;
        }
        weak += line.matches("](").count();
    }
    (strong > 0 || weak >= 2).then_some(Shape::Markdown)
}

/// One field's counts: fixed in size whatever the traffic.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct FieldShape {
    values: u64,
    markdown: u64,
    html: u64,
    /// Sources of the documentation values.
    sources: MiniHll,
    judged: u32,
    refused: u64,
    constructs: [Option<(Cow<'static, str>, u64)>; MAX_CONSTRUCTS],
}

impl FieldShape {
    fn observe(&mut self, value: &str, source: IpAddr) {
        self.values = self.values.saturating_add(1);
        let Some(shape) = shape(value) else {
            return;
        };
        match shape {
            Shape::Markdown => self.markdown = self.markdown.saturating_add(1),
            Shape::Html => self.html = self.html.saturating_add(1),
        }
        let source = crate::security::ipset::client_key(source).to_string();
        self.sources.insert_bytes(source.as_bytes());
        if self.judged >= MAX_JUDGED {
            return;
        }
        self.judged += 1;
        let read = &value.as_bytes()[..value.len().min(MAX_READ)];
        let Some(found) = ENGINE
            .detect(read)
            .filter(|f| f.finding.tier >= Tier::Medium)
        else {
            return;
        };
        self.refused = self.refused.saturating_add(1);
        let construct = found.finding.construct;
        if let Some(slot) = self
            .constructs
            .iter_mut()
            .find(|c| c.as_ref().is_none_or(|(name, _)| name == construct))
        {
            let count = slot.as_ref().map_or(0, |(_, n)| *n);
            *slot = Some((Cow::Borrowed(construct), count.saturating_add(1)));
        }
    }

    /// The kind to suggest, once enough documentation from enough sources is
    /// most of what the field takes.
    pub(crate) fn suggestion(&self) -> Option<(Kind, Value)> {
        let documents = self.markdown.saturating_add(self.html);
        let sources = self.sources.estimate();
        if documents < MIN_DOCUMENTS
            || sources < MIN_SOURCES
            || documents.saturating_mul(100) < self.values.saturating_mul(MIN_SHARE_PERCENT)
        {
            return None;
        }
        let kind = if self.html > self.markdown {
            Kind::RichText
        } else {
            Kind::Code
        };
        let constructs: BTreeMap<&str, u64> = self
            .constructs
            .iter()
            .flatten()
            .map(|(name, n)| (name.as_ref(), *n))
            .collect();
        let evidence = json!({
            "values": self.values,
            "documentation_values": documents,
            "distinct_sources": sources,
            // What the default rules refuse in this field today: the kind
            // would stop refusing it.
            "judged": self.judged,
            "refused_by_default": self.refused,
            "refused_constructs": constructs,
        });
        Some((kind, evidence))
    }
}

/// The fields of one endpoint.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Shapes(BTreeMap<String, FieldShape>);

impl Shapes {
    pub(crate) fn observe(&mut self, field: &str, value: &str, source: IpAddr) {
        if field.len() > 256 {
            return;
        }
        if !self.0.contains_key(field) && self.0.len() >= MAX_FIELDS {
            return;
        }
        self.0
            .entry(field.to_string())
            .or_default()
            .observe(value, source);
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, &FieldShape)> {
        self.0.iter().map(|(f, s)| (f.as_str(), s))
    }
}

/// The string values of a JSON body by field, named as the contract's field
/// kinds are (`body.items[].text`).
pub(crate) fn body_strings(body: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(value) = wafi_common::json::from_slice::<Value>(body) {
        walk(&value, &mut String::from("body"), 0, &mut out);
    }
    out
}

fn walk(value: &Value, field: &mut String, depth: usize, out: &mut Vec<(String, String)>) {
    if depth > 8 || out.len() >= MAX_VALUES {
        return;
    }
    let length = field.len();
    match value {
        Value::String(s) if depth > 0 => out.push((field.clone(), s.clone())),
        Value::Object(map) => {
            for (key, value) in map.iter() {
                field.push('.');
                field.push_str(key);
                walk(value, field, depth + 1, out);
                field.truncate(length);
            }
        }
        Value::Array(items) => {
            field.push_str("[]");
            for value in items {
                walk(value, field, depth + 1, out);
            }
            field.truncate(length);
        }
        _ => {}
    }
}

/// Whether `text` reads as it is written: no control character, white space
/// or invisible direction mark.
fn plain_text(text: &str) -> bool {
    !text.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}' | '\u{feff}')
    })
}

/// The contract line that applies a suggestion. `None` when the path or field
/// name, both the client's choice, could make the line read as another: an
/// operator takes it for contract text.
pub(crate) fn contract_line(
    method: &str,
    template: &str,
    field: &str,
    kind: Kind,
) -> Option<String> {
    if !plain_text(template) || !plain_text(field) {
        return None;
    }
    let method = method.to_ascii_lowercase();
    let kind = kind.as_str();
    if let Some(name) = field.strip_prefix("query.") {
        return Some(format!(
            "paths.{template}.{method}.parameters[name={name}, in=query].schema.x-wafi-kind: {kind}"
        ));
    }
    let mut schema = String::from("requestBody.content.application/json.schema");
    for part in field.strip_prefix("body.").unwrap_or(field).split('.') {
        let name = part.trim_end_matches("[]");
        if !name.is_empty() && name != "body" {
            schema.push_str(".properties.");
            schema.push_str(name);
        }
        for _ in 0..(part.len() - name.len()) / 2 {
            schema.push_str(".items");
        }
    }
    Some(format!(
        "paths.{template}.{method}.{schema}.x-wafi-kind: {kind}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_line_is_offered_for_a_name_that_disguises_it() {
        let line = |template: &str, field: &str| contract_line("POST", template, field, Kind::Code);
        assert!(line("/notes/{id}", "body.text").is_some());
        assert!(line("/notes", "query.q").is_some());
        assert!(line("/notes", "body.t\u{e9}l\u{e9}phone").is_some());
        for name in [
            "a b",
            "a\nsecurity: []",
            "a\tb",
            "a\u{0}b",
            "a\u{a0}b",
            "a\u{2028}b",
            "a\u{202e}b",
            "a\u{200b}b",
        ] {
            assert_eq!(line("/notes", &format!("body.{name}")), None, "{name:?}");
            assert_eq!(line("/notes", &format!("query.{name}")), None, "{name:?}");
            assert_eq!(line(&format!("/{name}"), "body.text"), None, "{name:?}");
        }
    }
}
