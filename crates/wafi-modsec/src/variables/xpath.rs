//! XPath for `XML:` targets other than `XML:/*` and `XML://@*` (which the
//! resolver answers from the flattened body): v3 evaluates the expression
//! with libxml2 over the document tree and inspects each node it selects,
//! an element by its text (`xmlNodeGetContent`), an attribute by its value.
//!
//! This is XPath 1.0's location paths (`/`, `//`, `.`, `..`, the `child`,
//! `descendant`, `descendant-or-self`, `self`, `parent` and `attribute`
//! axes, name tests, `*`, `text()`, `node()`), unions, and predicates with
//! positions, comparisons, `and`, `or` and the functions rules use
//! (`local-name`, `name`, `namespace-uri`, `string`, `contains`,
//! `starts-with`, `concat`, `substring-before`, `substring-after`,
//! `substring`, `translate`, `number`, `count`, `position`, `last`, `not`,
//! `normalize-space`, `string-length`, `true`, `false`). The tree is built
//! once per transaction from the body (decoding UTF-16/UCS-4 BOM/charset
//! when present); no DTD entity is expanded, while predefined XML entities
//! and character references in attributes are decoded. When a rule binds a
//! prefix with `xmlns:p=uri`, a prefixed name test matches elements and
//! attributes bound to that namespace URI regardless of the prefix written
//! in the document; unbound prefixes fall back to matching as written, and
//! unprefixed name tests match the local name in any namespace (inspecting
//! more, never less). An expression outside this subset (including unknown
//! functions or wrong arities) selects nothing and is reported when the
//! rules load.
//!
//! The work is bounded: elements nested deeper than [`MAX_TREE_DEPTH`]
//! give their text to their ancestor, and past [`budget`] node/character
//! visits an expression selects the document's full text and attribute
//! values instead so inspection cannot be silently bypassed by budget
//! exhaustion.

use std::collections::{HashMap, HashSet};

use crate::xml::{Event, Reader};

/// Expressions nested deeper than this are not read.
const MAX_DEPTH: usize = 32;

/// Maximum AST nodes permitted in a single XPath expression, preventing
/// left-deep binary chains (`1=1 or 1=1 or ...`) from overflowing 2 MiB stacks.
const MAX_EXPR_NODES: usize = 256;

/// Elements nested deeper than this are not nodes of their own.
const MAX_TREE_DEPTH: usize = 64;

/// Maximum total string bytes materialized during one XPath evaluation.
const MIN_CHAR_BUDGET: usize = 4 * 1024 * 1024;

/// Cap on individual attribute entries returned in the budget-exhaustion
/// fallback before remaining attributes are merged into one bounded string.
const FALLBACK_MAX_ATTRS: usize = 2048;

/// The node visits an expression may make over a document of `nodes`.
fn budget(nodes: usize) -> usize {
    1_000_000 + 64usize.saturating_mul(nodes)
}

/// A document element, its interned namespace URI handle, attributes and children.
struct Element {
    name: String,
    ns_uri: Option<u32>,
    /// `(name, value, interned_namespace_uri)` for each attribute.
    attributes: Vec<(String, String, Option<u32>)>,
    children: Vec<Node>,
    parent: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Node {
    Root,
    Element(usize),
    /// An attribute: its element and index.
    Attribute(usize, usize),
    /// A text node, an index into [`Document::texts`].
    Text(usize),
}

/// The tree of an XML body.
pub struct Document {
    elements: Vec<Element>,
    texts: Vec<String>,
    /// Text nodes' parents.
    text_parent: Vec<usize>,
    /// Interned namespace URI strings referenced by `Option<u32>` handles.
    ns_uris: Vec<String>,
    root_children: Vec<Node>,
    attr_count: usize,
    total_bytes: usize,
}

/// Decode and normalize an XML attribute value (including non-UTF-8 Latin-1
/// bytes via stand-in characters, XML 1.0 §3.3.3 whitespace normalization,
/// and lenient predefined/numeric entity expansion).
fn decode_attr_value(raw: &[u8]) -> String {
    let text = match std::str::from_utf8(raw) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => crate::bytes::text_cow(raw),
    };
    match crate::xml::normalize_attr_str(&text) {
        Ok(v) => v.into_owned(),
        Err(_) => normalize_attr_lenient(&text),
    }
}

/// Single-pass O(N) lenient attribute normalization when a value contains an
/// unknown or malformed `&...` reference: still normalizes XML whitespace and
/// expands all valid predefined/numeric character references.
fn normalize_attr_lenient(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    while pos < bytes.len() {
        let mut next = pos;
        while next < bytes.len() && !matches!(bytes[next], b'&' | b'\t' | b'\n' | b'\r') {
            next += 1;
        }
        out.push_str(&text[pos..next]);
        if next >= bytes.len() {
            break;
        }
        match bytes[next] {
            b'&' => {
                let search_end = (next + 1 + 32).min(bytes.len());
                if let Some(rel) = bytes[next + 1..search_end].iter().position(|&b| b == b';') {
                    let name = &text[next + 1..next + 1 + rel];
                    if let Some(s) = crate::xml::predefined(name) {
                        out.push_str(s);
                        pos = next + 1 + rel + 1;
                        continue;
                    }
                    if let Some(ch) = crate::xml::character(name) {
                        out.push(ch);
                        pos = next + 1 + rel + 1;
                        continue;
                    }
                }
                out.push('&');
                pos = next + 1;
            }
            b'\r' => {
                out.push(' ');
                pos = if bytes.get(next + 1) == Some(&b'\n') {
                    next + 2
                } else {
                    next + 1
                };
            }
            _ => {
                out.push(' ');
                pos = next + 1;
            }
        }
    }
    out
}

/// Leniently salvage remaining quoted `key="val"` / `key='val'` attributes
/// after a malformed attribute error in a start tag.
fn salvage_raw_attributes(raw: &[u8], skip: usize) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        while i < raw.len() && raw[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < raw.len()
            && !raw[i].is_ascii_whitespace()
            && !matches!(raw[i], b'=' | b'"' | b'\'' | b'<' | b'>')
        {
            i += 1;
        }
        let key = &raw[key_start..i];
        while i < raw.len() && raw[i].is_ascii_whitespace() {
            i += 1;
        }
        if key.is_empty() || raw.get(i) != Some(&b'=') {
            if i == key_start {
                i += 1;
            }
            continue;
        }
        i += 1;
        while i < raw.len() && raw[i].is_ascii_whitespace() {
            i += 1;
        }
        let Some(&quote @ (b'"' | b'\'')) = raw.get(i) else {
            continue;
        };
        let val_start = i + 1;
        let Some(rel) = raw[val_start..].iter().position(|&b| b == quote) else {
            let val = decode_attr_value(&raw[val_start..]);
            if seen >= skip {
                out.push((String::from_utf8_lossy(key).into_owned(), val));
            }
            break;
        };
        let val = decode_attr_value(&raw[val_start..val_start + rel]);
        if seen >= skip {
            out.push((String::from_utf8_lossy(key).into_owned(), val));
        }
        seen += 1;
        i = val_start + rel + 1;
    }
    out
}

/// Intern a non-empty namespace URI into `ns_uris`, returning its handle.
fn intern_ns(ns_uris: &mut Vec<String>, map: &mut HashMap<String, u32>, uri: &str) -> Option<u32> {
    if uri.is_empty() {
        return None;
    }
    if let Some(&id) = map.get(uri) {
        return Some(id);
    }
    let id = u32::try_from(ns_uris.len()).ok()?;
    let owned = uri.to_string();
    ns_uris.push(owned.clone());
    map.insert(owned, id);
    Some(id)
}

impl Document {
    /// The tree of `body` (UTF-8 or UTF-16/UCS-4 via BOM/heuristics).
    #[cfg(test)]
    pub(crate) fn parse(body: &[u8]) -> Self {
        Self::parse_with_content_types(body, &[])
    }

    /// The tree of `body`, decoding UTF-16/UCS-4 using the canonical XML wide
    /// decoder and preserving buffered text even on truncated/malformed input.
    pub(crate) fn parse_with_content_types(body: &[u8], content_types: &[String]) -> Self {
        let wide = crate::variables::decode_xml_wide_with_spans(body, content_types)
            .map(|(decoded, _)| decoded);
        let raw = wide.as_deref().unwrap_or(body);
        let body = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw);
        let mut doc = Document {
            elements: Vec::new(),
            texts: Vec::new(),
            text_parent: Vec::new(),
            ns_uris: Vec::new(),
            root_children: Vec::new(),
            attr_count: 0,
            total_bytes: 0,
        };
        let mut reader = Reader::new(body);
        let mut open: Vec<usize> = Vec::new();
        let mut ns_intern: HashMap<String, u32> = HashMap::new();
        let mut active_default_ns: Option<u32> = None;
        let mut active_prefix_ns: HashMap<String, u32> = HashMap::new();
        type NsScopeUndo = (Option<u32>, Vec<(String, Option<u32>)>);
        let mut ns_undo: Vec<NsScopeUndo> = Vec::new();
        // Elements open below MAX_TREE_DEPTH, not in the tree.
        let mut skipped = 0usize;
        let mut text = String::new();
        loop {
            let event = match reader.next_event() {
                Ok(Event::Eof) | Err(_) => {
                    if let Some(&parent) = open.last() {
                        doc.flush_text(&mut text, parent);
                    }
                    break;
                }
                Ok(event) => event,
            };
            let content = match &event {
                Event::Text(t) | Event::CData(t) => Some(crate::bytes::text_cow(t).into_owned()),
                Event::Ref(r) => {
                    let name = String::from_utf8_lossy(r);
                    crate::xml::predefined(&name)
                        .map(str::to_string)
                        .or_else(|| crate::xml::character(&name).map(String::from))
                }
                _ => None,
            };
            if let Some(content) = content {
                text.push_str(&content);
                continue;
            }
            if skipped > 0 && matches!(event, Event::Start(_) | Event::End(_)) {
                // Inside elements left out of the tree: their text goes to
                // the ancestor that is in it.
            } else if let Some(&parent) = open.last() {
                doc.flush_text(&mut text, parent);
            } else {
                text.clear();
            }
            match event {
                Event::Start(_) if skipped > 0 || open.len() >= MAX_TREE_DEPTH => skipped += 1,
                Event::End(_) if skipped > 0 => skipped -= 1,
                Event::Start(tag) => {
                    let id = doc.elements.len();
                    let name = String::from_utf8_lossy(tag.name()).into_owned();
                    let mut raw_attrs: Vec<(String, String)> = Vec::new();
                    let mut attr_error = false;
                    for attr in tag.attributes() {
                        match attr {
                            Ok(attr) => {
                                let key = String::from_utf8_lossy(attr.key).into_owned();
                                let value = decode_attr_value(attr.value);
                                raw_attrs.push((key, value));
                            }
                            Err(_) => {
                                attr_error = true;
                                break;
                            }
                        }
                    }
                    if attr_error {
                        raw_attrs.extend(salvage_raw_attributes(
                            tag.raw_attributes(),
                            raw_attrs.len(),
                        ));
                    }
                    let prev_default = active_default_ns;
                    let mut undo_prefixes: Vec<(String, Option<u32>)> = Vec::new();
                    for (k, v) in &raw_attrs {
                        if k == "xmlns" {
                            active_default_ns = intern_ns(&mut doc.ns_uris, &mut ns_intern, v);
                        } else if let Some(prefix) = k.strip_prefix("xmlns:") {
                            let prev = match intern_ns(&mut doc.ns_uris, &mut ns_intern, v) {
                                Some(uri_id) => active_prefix_ns.insert(prefix.to_string(), uri_id),
                                None => active_prefix_ns.remove(prefix),
                            };
                            undo_prefixes.push((prefix.to_string(), prev));
                        }
                    }
                    ns_undo.push((prev_default, undo_prefixes));
                    let elem_ns = match name.split_once(':') {
                        Some((p, _)) => active_prefix_ns.get(p).copied(),
                        None => active_default_ns,
                    };
                    let mut attributes = Vec::with_capacity(raw_attrs.len());
                    for (key, value) in raw_attrs {
                        // W3C Namespaces in XML: unprefixed attributes never
                        // inherit the default namespace.
                        let attr_ns = if key == "xmlns" || key.starts_with("xmlns:") {
                            None
                        } else {
                            key.split_once(':')
                                .and_then(|(p, _)| active_prefix_ns.get(p).copied())
                        };
                        doc.total_bytes = doc.total_bytes.saturating_add(value.len());
                        doc.attr_count += 1;
                        attributes.push((key, value, attr_ns));
                    }
                    let parent = open.last().copied();
                    match parent {
                        Some(p) => doc.elements[p].children.push(Node::Element(id)),
                        None => doc.root_children.push(Node::Element(id)),
                    }
                    doc.elements.push(Element {
                        name,
                        ns_uri: elem_ns,
                        attributes,
                        children: Vec::new(),
                        parent,
                    });
                    open.push(id);
                }
                Event::End(_) => {
                    open.pop();
                    if let Some((prev_default, undo_prefixes)) = ns_undo.pop() {
                        active_default_ns = prev_default;
                        for (prefix, prev) in undo_prefixes.into_iter().rev() {
                            match prev {
                                Some(id) => {
                                    active_prefix_ns.insert(prefix, id);
                                }
                                None => {
                                    active_prefix_ns.remove(&prefix);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        doc
    }

    fn flush_text(&mut self, text: &mut String, parent: usize) {
        if text.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(text.len());
        self.elements[parent]
            .children
            .push(Node::Text(self.texts.len()));
        self.texts.push(std::mem::take(text));
        self.text_parent.push(parent);
    }

    fn children(&self, node: Node) -> &[Node] {
        match node {
            Node::Root => &self.root_children,
            Node::Element(e) => &self.elements[e].children,
            _ => &[],
        }
    }

    fn parent(&self, node: Node) -> Option<Node> {
        match node {
            Node::Root => None,
            Node::Element(e) => Some(self.elements[e].parent.map_or(Node::Root, Node::Element)),
            Node::Attribute(e, _) => Some(Node::Element(e)),
            Node::Text(t) => Some(Node::Element(self.text_parent[t])),
        }
    }

    /// Bounded fallback values returned when evaluation exhausts its work or
    /// byte budget: always includes the full document text, plus all
    /// non-`xmlns` attribute values so `@attr` rules never fail open.
    fn fallback_values(&self) -> Vec<String> {
        let mut root_text = String::new();
        let mut stack: Vec<Node> = self.root_children.iter().rev().copied().collect();
        while let Some(n) = stack.pop() {
            match n {
                Node::Text(t) => {
                    let s = &self.texts[t];
                    if root_text.len().saturating_add(s.len()) <= MIN_CHAR_BUDGET {
                        root_text.push_str(s);
                    }
                }
                Node::Element(_) => stack.extend(self.children(n).iter().rev()),
                _ => {}
            }
        }
        let mut out = vec![root_text];
        let mut attr_bytes = 0usize;
        let mut overflow = String::new();
        let mut emitted = 0usize;
        for elem in &self.elements {
            for (k, v, _) in &elem.attributes {
                if k == "xmlns" || k.starts_with("xmlns:") || v.is_empty() {
                    continue;
                }
                if attr_bytes.saturating_add(v.len()) > MIN_CHAR_BUDGET {
                    continue;
                }
                attr_bytes += v.len();
                if emitted < FALLBACK_MAX_ATTRS {
                    out.push(v.clone());
                    emitted += 1;
                } else {
                    if !overflow.is_empty() {
                        overflow.push(' ');
                    }
                    overflow.push_str(v);
                }
            }
        }
        if !overflow.is_empty() {
            out.push(overflow);
        }
        out
    }

    fn name(&self, node: Node) -> &str {
        match node {
            Node::Element(e) => &self.elements[e].name,
            Node::Attribute(e, i) => &self.elements[e].attributes[i].0,
            _ => "",
        }
    }

    fn ns_uri(&self, node: Node) -> Option<&str> {
        let id = match node {
            Node::Element(e) => self.elements[e].ns_uri,
            Node::Attribute(e, i) => self.elements[e].attributes[i].2,
            _ => None,
        }?;
        self.ns_uris.get(id as usize).map(String::as_str)
    }

    /// Descendants of `node` in document order (not `node`), charging `budget`
    /// on every pushed node and stopping immediately if exhausted.
    fn descendants_bounded(
        &self,
        node: Node,
        out: &mut Vec<Node>,
        budget: &std::cell::Cell<usize>,
    ) -> bool {
        let mut stack: Vec<Node> = self.children(node).iter().rev().copied().collect();
        while let Some(n) = stack.pop() {
            let left = budget.get();
            if left == 0 {
                return false;
            }
            budget.set(left - 1);
            out.push(n);
            stack.extend(self.children(n).iter().rev());
        }
        true
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Axis {
    Child,
    Descendant,
    DescendantOrSelf,
    Itself,
    Parent,
    Attribute,
}

#[derive(Clone, PartialEq, Debug)]
enum NodeTest {
    /// A name (`prefix:local` or `local`), `*` or `prefix:*`.
    Name(String),
    Text,
    Node,
}

#[derive(Clone, PartialEq, Debug)]
struct Step {
    axis: Axis,
    test: NodeTest,
    predicates: Vec<Expr>,
}

#[derive(Clone, PartialEq, Debug)]
enum Expr {
    /// A location path: from the root or the context node.
    Path {
        absolute: bool,
        steps: Vec<Step>,
    },
    Literal(String),
    Number(f64),
    Call(String, Vec<Expr>),
    Binary(Box<Expr>, Op, Box<Expr>),
    Union(Vec<Expr>),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Op {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// A compiled XPath expression.
#[derive(Debug, Clone, PartialEq)]
pub struct XPath(Expr);

/// An expression's value.
enum Value {
    Nodes(Vec<Node>),
    Str(String),
    Num(f64),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Slash,
    DoubleSlash,
    Dot,
    DotDot,
    At,
    Star,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Pipe,
    Colons,
    Op(Op),
    Name(String),
    Literal(String),
    Number(f64),
}

fn tokens(text: &str) -> Option<Vec<Token>> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let two = b.get(i + 1).copied();
        let (token, len) = match c {
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += 1;
                continue;
            }
            b'/' if two == Some(b'/') => (Token::DoubleSlash, 2),
            b'/' => (Token::Slash, 1),
            b'.' if two == Some(b'.') => (Token::DotDot, 2),
            b'.' if !two.is_some_and(|d| d.is_ascii_digit()) => (Token::Dot, 1),
            b'@' => (Token::At, 1),
            b'*' => (Token::Star, 1),
            b'(' => (Token::LParen, 1),
            b')' => (Token::RParen, 1),
            b'[' => (Token::LBracket, 1),
            b']' => (Token::RBracket, 1),
            b',' => (Token::Comma, 1),
            b'|' => (Token::Pipe, 1),
            b':' if two == Some(b':') => (Token::Colons, 2),
            b'=' => (Token::Op(Op::Eq), 1),
            b'!' if two == Some(b'=') => (Token::Op(Op::Ne), 2),
            b'<' if two == Some(b'=') => (Token::Op(Op::Le), 2),
            b'<' => (Token::Op(Op::Lt), 1),
            b'>' if two == Some(b'=') => (Token::Op(Op::Ge), 2),
            b'>' => (Token::Op(Op::Gt), 1),
            b'"' | b'\'' => {
                let end = b[i + 1..].iter().position(|&q| q == c)?;
                let literal = text[i + 1..i + 1 + end].to_string();
                (Token::Literal(literal), end + 2)
            }
            b'0'..=b'9' | b'.' => {
                let end = b[i..]
                    .iter()
                    .position(|d| !d.is_ascii_digit() && *d != b'.')
                    .unwrap_or(b.len() - i);
                (Token::Number(text[i..i + end].parse().ok()?), end)
            }
            _ => {
                // A name, with one `prefix:` (not `::`), or `prefix:*`.
                let name_byte = |d: u8| {
                    d.is_ascii_alphanumeric() || matches!(d, b'_' | b'-' | b'.') || d >= 0x80
                };
                let mut end = i;
                while end < b.len() && name_byte(b[end]) {
                    end += 1;
                }
                if end == i {
                    return None;
                }
                if b.get(end) == Some(&b':') && b.get(end + 1) != Some(&b':') {
                    if b.get(end + 1) == Some(&b'*') {
                        end += 2;
                    } else {
                        end += 1;
                        while end < b.len() && name_byte(b[end]) {
                            end += 1;
                        }
                    }
                }
                let name = text[i..end].to_string();
                let len = end - i;
                match name.as_str() {
                    "and" | "or"
                        if out.last().is_some_and(|t| {
                            matches!(
                                t,
                                Token::RParen
                                    | Token::RBracket
                                    | Token::Literal(_)
                                    | Token::Number(_)
                                    | Token::Name(_)
                                    | Token::Star
                                    | Token::Dot
                                    | Token::DotDot
                            )
                        }) =>
                    {
                        (Token::Op(if name == "and" { Op::And } else { Op::Or }), len)
                    }
                    _ => (Token::Name(name), len),
                }
            }
        };
        out.push(token);
        i += len;
    }
    Some(out)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
    nodes: usize,
}

/// Whether `name` is a supported XPath 1.0 function with valid argument count.
fn is_supported_function(name: &str, argc: usize) -> bool {
    match name {
        "local-name" | "name" | "namespace-uri" | "string" | "string-length"
        | "normalize-space" | "number" => argc <= 1,
        "contains" | "starts-with" | "substring-before" | "substring-after" => argc == 2,
        "substring" => matches!(argc, 2 | 3),
        "translate" => argc == 3,
        "concat" => argc >= 2,
        "count" | "not" | "boolean" => argc == 1,
        "position" | "last" | "true" | "false" => argc == 0,
        _ => false,
    }
}

impl Parser {
    fn bump_node(&mut self) -> Option<()> {
        self.nodes += 1;
        (self.nodes <= MAX_EXPR_NODES).then_some(())
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn eat(&mut self, token: &Token) -> bool {
        let found = self.peek() == Some(token);
        if found {
            self.pos += 1;
        }
        found
    }

    fn expr(&mut self) -> Option<Expr> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return None;
        }
        let e = self.binary(0);
        self.depth -= 1;
        e
    }

    /// Precedence climbing: or, and, equality, relational.
    fn binary(&mut self, level: usize) -> Option<Expr> {
        const LEVELS: [&[Op]; 4] = [
            &[Op::Or],
            &[Op::And],
            &[Op::Eq, Op::Ne],
            &[Op::Lt, Op::Le, Op::Gt, Op::Ge],
        ];
        if level == LEVELS.len() {
            return self.union();
        }
        let mut left = self.binary(level + 1)?;
        while let Some(Token::Op(op)) = self.peek() {
            let op = *op;
            if !LEVELS[level].contains(&op) {
                break;
            }
            self.pos += 1;
            self.bump_node()?;
            let right = self.binary(level + 1)?;
            left = Expr::Binary(Box::new(left), op, Box::new(right));
        }
        Some(left)
    }

    fn union(&mut self) -> Option<Expr> {
        let mut parts = vec![self.path_expr()?];
        while self.eat(&Token::Pipe) {
            self.bump_node()?;
            parts.push(self.path_expr()?);
        }
        Some(if parts.len() == 1 {
            parts.pop()?
        } else {
            Expr::Union(parts)
        })
    }

    fn path_expr(&mut self) -> Option<Expr> {
        self.bump_node()?;
        match self.peek()? {
            Token::Literal(_) => match self.next()? {
                Token::Literal(s) => Some(Expr::Literal(s)),
                _ => None,
            },
            Token::Number(_) => match self.next()? {
                Token::Number(n) => Some(Expr::Number(n)),
                _ => None,
            },
            Token::LParen => {
                self.pos += 1;
                let e = self.expr()?;
                self.eat(&Token::RParen).then_some(e)
            }
            Token::Name(name)
                if self.tokens.get(self.pos + 1) == Some(&Token::LParen)
                    && !matches!(name.as_str(), "text" | "node") =>
            {
                let Some(Token::Name(name)) = self.next() else {
                    return None;
                };
                self.pos += 1;
                let mut args = Vec::new();
                if !self.eat(&Token::RParen) {
                    loop {
                        args.push(self.expr()?);
                        if self.eat(&Token::RParen) {
                            break;
                        }
                        if !self.eat(&Token::Comma) {
                            return None;
                        }
                    }
                }
                is_supported_function(&name, args.len()).then_some(Expr::Call(name, args))
            }
            _ => self.location_path(),
        }
    }

    fn location_path(&mut self) -> Option<Expr> {
        let mut steps = Vec::new();
        let absolute = match self.peek() {
            Some(Token::Slash) => {
                self.pos += 1;
                // `/` alone selects the root.
                if !self.starts_step() {
                    return Some(Expr::Path {
                        absolute: true,
                        steps,
                    });
                }
                true
            }
            Some(Token::DoubleSlash) => {
                self.pos += 1;
                steps.push(descendant_or_self());
                true
            }
            _ => false,
        };
        steps.push(self.step()?);
        loop {
            if self.eat(&Token::Slash) {
                steps.push(self.step()?);
            } else if self.eat(&Token::DoubleSlash) {
                steps.push(descendant_or_self());
                steps.push(self.step()?);
            } else {
                break;
            }
        }
        Some(Expr::Path { absolute, steps })
    }

    fn starts_step(&self) -> bool {
        matches!(
            self.peek(),
            Some(Token::Name(_) | Token::Star | Token::At | Token::Dot | Token::DotDot)
        )
    }

    fn step(&mut self) -> Option<Step> {
        self.bump_node()?;
        if self.eat(&Token::Dot) {
            return Some(Step {
                axis: Axis::Itself,
                test: NodeTest::Node,
                predicates: Vec::new(),
            });
        }
        if self.eat(&Token::DotDot) {
            return Some(Step {
                axis: Axis::Parent,
                test: NodeTest::Node,
                predicates: Vec::new(),
            });
        }
        let mut axis = Axis::Child;
        if self.eat(&Token::At) {
            axis = Axis::Attribute;
        } else if let (Some(Token::Name(name)), Some(Token::Colons)) =
            (self.peek(), self.tokens.get(self.pos + 1))
        {
            axis = match name.as_str() {
                "child" => Axis::Child,
                "descendant" => Axis::Descendant,
                "descendant-or-self" => Axis::DescendantOrSelf,
                "self" => Axis::Itself,
                "parent" => Axis::Parent,
                "attribute" => Axis::Attribute,
                _ => return None,
            };
            self.pos += 2;
        }
        let test = match self.next()? {
            Token::Star => NodeTest::Name("*".into()),
            Token::Name(name) if self.peek() == Some(&Token::LParen) => {
                self.pos += 1;
                if !self.eat(&Token::RParen) {
                    return None;
                }
                match name.as_str() {
                    "text" => NodeTest::Text,
                    "node" => NodeTest::Node,
                    _ => return None,
                }
            }
            Token::Name(name) => NodeTest::Name(name),
            _ => return None,
        };
        let mut predicates = Vec::new();
        while self.eat(&Token::LBracket) {
            predicates.push(self.expr()?);
            if !self.eat(&Token::RBracket) {
                return None;
            }
        }
        Some(Step {
            axis,
            test,
            predicates,
        })
    }
}

fn descendant_or_self() -> Step {
    Step {
        axis: Axis::DescendantOrSelf,
        test: NodeTest::Node,
        predicates: Vec::new(),
    }
}

impl XPath {
    /// The expression, or `None` when it is outside the subset read here.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parser = Parser {
            tokens: tokens(text)?,
            pos: 0,
            depth: 0,
            nodes: 0,
        };
        let expr = parser.expr()?;
        (parser.pos == parser.tokens.len()).then_some(Self(expr))
    }

    /// The string values of what the expression selects, in document
    /// order, without extra `xmlns` rule bindings.
    #[cfg(test)]
    pub(crate) fn select(&self, doc: &Document) -> Vec<String> {
        self.select_with_namespaces(doc, &[])
    }

    /// The string values of what the expression selects, in document
    /// order, resolving any prefixes declared in `xmlns` against the
    /// document's in-scope XML namespace URIs.
    pub(crate) fn select_with_namespaces(
        &self,
        doc: &Document,
        xmlns: &[(String, String)],
    ) -> Vec<String> {
        let nodes = doc.elements.len() + doc.texts.len() + doc.attr_count;
        let eval = Eval {
            doc,
            xmlns,
            budget: std::cell::Cell::new(budget(nodes)),
            char_budget: std::cell::Cell::new(
                MIN_CHAR_BUDGET.max(doc.total_bytes.saturating_mul(8)),
            ),
            visit_epoch: std::cell::Cell::new(0),
            seen_elem: std::cell::RefCell::new(Vec::new()),
            seen_text: std::cell::RefCell::new(Vec::new()),
        };
        let value = eval.expr(&self.0, Node::Root, 1, 1);
        if eval.budget.get() == 0 {
            return doc.fallback_values();
        }
        let out = match value {
            Value::Nodes(nodes) => {
                let mut results = Vec::with_capacity(nodes.len());
                for n in nodes {
                    if eval.budget.get() == 0 {
                        return doc.fallback_values();
                    }
                    results.push(eval.string_value(n));
                }
                results
            }
            Value::Str(s) => vec![s],
            Value::Num(n) => vec![number_string(n)],
            Value::Bool(b) => vec![b.to_string()],
        };
        if eval.budget.get() == 0 {
            doc.fallback_values()
        } else {
            out
        }
    }
}

fn number_string(n: f64) -> String {
    if n.is_nan() {
        return "NaN".to_string();
    }
    if n == 0.0 {
        return "0".to_string();
    }
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        n.to_string()
    }
}

fn normalize_zero(n: f64) -> f64 {
    if n == 0.0 {
        0.0
    } else {
        n
    }
}

struct Eval<'d> {
    doc: &'d Document,
    /// Rule-level `xmlns:prefix=uri` namespace bindings.
    xmlns: &'d [(String, String)],
    /// Node visits left; at 0 evaluation stops and falls back to full doc.
    budget: std::cell::Cell<usize>,
    /// Remaining materialized string bytes; exhaustion trips `budget` to 0.
    char_budget: std::cell::Cell<usize>,
    /// Epoch-stamped reusable visited arrays for multi-node descendant walks.
    visit_epoch: std::cell::Cell<u32>,
    seen_elem: std::cell::RefCell<Vec<u32>>,
    seen_text: std::cell::RefCell<Vec<u32>>,
}

impl Eval<'_> {
    /// Deduct `cost` node visits; returns `false` and zeroes budget on exhaustion.
    fn charge(&self, cost: usize) -> bool {
        let left = self.budget.get();
        if left == 0 || cost >= left {
            self.budget.set(0);
            return false;
        }
        self.budget.set(left - cost);
        true
    }

    /// Deduct `bytes` of materialized string output; exhaustion trips `budget`.
    fn charge_bytes(&self, bytes: usize) -> bool {
        let left = self.char_budget.get();
        if bytes > left {
            self.char_budget.set(0);
            self.budget.set(0);
            return false;
        }
        self.char_budget.set(left - bytes);
        true
    }

    /// Metered string value of `node` (bounded in both node visits and bytes).
    fn string_value(&self, node: Node) -> String {
        match node {
            Node::Attribute(e, i) => {
                let s = &self.doc.elements[e].attributes[i].1;
                if !self.charge(1) || !self.charge_bytes(s.len()) {
                    return String::new();
                }
                s.clone()
            }
            Node::Text(t) => {
                let s = &self.doc.texts[t];
                if !self.charge(1) || !self.charge_bytes(s.len()) {
                    return String::new();
                }
                s.clone()
            }
            Node::Root | Node::Element(_) => {
                let mut out = String::new();
                let mut stack: Vec<Node> = self.doc.children(node).iter().rev().copied().collect();
                if !self.charge(1) {
                    return out;
                }
                while let Some(n) = stack.pop() {
                    if !self.charge(1) {
                        return String::new();
                    }
                    match n {
                        Node::Text(t) => {
                            let s = &self.doc.texts[t];
                            if !self.charge_bytes(s.len()) {
                                return String::new();
                            }
                            out.push_str(s);
                        }
                        Node::Element(_) => stack.extend(self.doc.children(n).iter().rev()),
                        _ => {}
                    }
                }
                out
            }
        }
    }

    fn expr(&self, expr: &Expr, context: Node, position: usize, size: usize) -> Value {
        if !self.charge(1) {
            return Value::Nodes(Vec::new());
        }
        match expr {
            Expr::Literal(s) => Value::Str(s.clone()),
            Expr::Number(n) => Value::Num(*n),
            Expr::Path { absolute, steps } => {
                let start = if *absolute { Node::Root } else { context };
                let mut nodes = vec![start];
                for step in steps {
                    if self.budget.get() == 0 {
                        return Value::Nodes(Vec::new());
                    }
                    nodes = self.step(step, &nodes);
                }
                Value::Nodes(nodes)
            }
            Expr::Union(parts) => {
                let mut nodes = Vec::new();
                for part in parts {
                    if self.budget.get() == 0 {
                        return Value::Nodes(Vec::new());
                    }
                    if let Value::Nodes(n) = self.expr(part, context, position, size) {
                        nodes.extend(n);
                    }
                }
                nodes.sort();
                nodes.dedup();
                Value::Nodes(nodes)
            }
            Expr::Binary(left, op, right) => {
                let l = self.expr(left, context, position, size);
                if self.budget.get() == 0 {
                    return Value::Bool(false);
                }
                match op {
                    Op::Or => Value::Bool(
                        self.boolean(&l)
                            || self.boolean(&self.expr(right, context, position, size)),
                    ),
                    Op::And => Value::Bool(
                        self.boolean(&l)
                            && self.boolean(&self.expr(right, context, position, size)),
                    ),
                    _ => {
                        let r = self.expr(right, context, position, size);
                        if self.budget.get() == 0 {
                            return Value::Bool(false);
                        }
                        Value::Bool(self.compare(&l, *op, &r))
                    }
                }
            }
            Expr::Call(name, args) => self.call(name, args, context, position, size),
        }
    }

    fn call(
        &self,
        name: &str,
        args: &[Expr],
        context: Node,
        position: usize,
        size: usize,
    ) -> Value {
        let arg = |i: usize| args.get(i).map(|a| self.expr(a, context, position, size));
        let string_arg = |i: usize| match arg(i) {
            Some(v) => self.string(&v),
            None => self.string_value(context),
        };
        let number_arg = |i: usize| match arg(i) {
            Some(v) => self.number(&v),
            None => self
                .string_value(context)
                .trim()
                .parse()
                .unwrap_or(f64::NAN),
        };
        let first_node = |i: usize| match arg(i) {
            Some(Value::Nodes(n)) => n.first().copied(),
            Some(_) => None,
            None => Some(context),
        };
        match name {
            "local-name" => Value::Str(first_node(0).map_or(String::new(), |n| {
                let name = self.doc.name(n);
                name.rsplit_once(':').map_or(name, |(_, l)| l).to_string()
            })),
            "name" => {
                Value::Str(first_node(0).map_or(String::new(), |n| self.doc.name(n).to_string()))
            }
            "namespace-uri" => Value::Str(
                first_node(0)
                    .and_then(|n| self.doc.ns_uri(n))
                    .unwrap_or("")
                    .to_string(),
            ),
            "string" => Value::Str(string_arg(0)),
            "concat" => {
                let mut out = String::new();
                for i in 0..args.len() {
                    if self.budget.get() == 0 {
                        return Value::Str(String::new());
                    }
                    let part = string_arg(i);
                    if !self.charge_bytes(part.len()) {
                        return Value::Str(String::new());
                    }
                    out.push_str(&part);
                }
                Value::Str(out)
            }
            "contains" => Value::Bool(string_arg(0).contains(&string_arg(1))),
            "starts-with" => Value::Bool(string_arg(0).starts_with(&string_arg(1))),
            "substring-before" => {
                let s = string_arg(0);
                let needle = string_arg(1);
                let out = match s.find(&needle) {
                    Some(idx) => s[..idx].to_string(),
                    None => String::new(),
                };
                Value::Str(out)
            }
            "substring-after" => {
                let s = string_arg(0);
                let needle = string_arg(1);
                let out = match s.find(&needle) {
                    Some(idx) => s[idx + needle.len()..].to_string(),
                    None => String::new(),
                };
                Value::Str(out)
            }
            "substring" => {
                let s = string_arg(0);
                let start = number_arg(1).round();
                let len = args.get(2).map(|_| number_arg(2).round());
                if start.is_nan() || len.is_some_and(|l| l.is_nan() || l <= 0.0) {
                    return Value::Str(String::new());
                }
                let end = len.map(|l| start + l);
                let out: String = s
                    .chars()
                    .enumerate()
                    .filter(|&(i, _)| {
                        let pos = (i + 1) as f64;
                        pos >= start && end.is_none_or(|e| pos < e)
                    })
                    .map(|(_, c)| c)
                    .collect();
                Value::Str(out)
            }
            "translate" => {
                let s = string_arg(0);
                let from: Vec<char> = string_arg(1).chars().collect();
                let to: Vec<char> = string_arg(2).chars().collect();
                let mut out = String::with_capacity(s.len());
                for ch in s.chars() {
                    if let Some(idx) = from.iter().position(|&c| c == ch) {
                        if let Some(&mapped) = to.get(idx) {
                            out.push(mapped);
                        }
                    } else {
                        out.push(ch);
                    }
                }
                if !self.charge_bytes(out.len()) {
                    return Value::Str(String::new());
                }
                Value::Str(out)
            }
            "normalize-space" => Value::Str(
                string_arg(0)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            "string-length" => Value::Num(string_arg(0).chars().count() as f64),
            "number" => Value::Num(number_arg(0)),
            "count" => Value::Num(match arg(0) {
                Some(Value::Nodes(n)) => n.len() as f64,
                _ => 0.0,
            }),
            "position" => Value::Num(position as f64),
            "last" => Value::Num(size as f64),
            "not" => Value::Bool(!arg(0).is_some_and(|v| self.boolean(&v))),
            "boolean" => Value::Bool(arg(0).is_some_and(|v| self.boolean(&v))),
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => Value::Nodes(Vec::new()),
        }
    }

    /// The nodes `step` selects from each of `nodes`, in document order.
    fn step(&self, step: &Step, nodes: &[Node]) -> Vec<Node> {
        if nodes.is_empty() || self.budget.get() == 0 {
            return Vec::new();
        }
        // Fast O(N) deduplicated walk for predicate-free descendant axes
        // (`//` desugars to `descendant-or-self::node()` with no predicates):
        // prevents O(N * depth) memory/sort amplification when nested elements
        // appear in `nodes`.
        if step.predicates.is_empty()
            && matches!(step.axis, Axis::Descendant | Axis::DescendantOrSelf)
        {
            return self.step_descendants_dedup(step, nodes);
        }
        let mut out = Vec::new();
        for &node in nodes {
            if self.budget.get() == 0 {
                return Vec::new();
            }
            let mut candidates = Vec::new();
            match step.axis {
                Axis::Child => {
                    let children = self.doc.children(node);
                    if !self.charge(children.len()) {
                        return Vec::new();
                    }
                    candidates.extend_from_slice(children);
                }
                Axis::Descendant => {
                    if !self
                        .doc
                        .descendants_bounded(node, &mut candidates, &self.budget)
                    {
                        return Vec::new();
                    }
                }
                Axis::DescendantOrSelf => {
                    if !self.charge(1) {
                        return Vec::new();
                    }
                    candidates.push(node);
                    if !self
                        .doc
                        .descendants_bounded(node, &mut candidates, &self.budget)
                    {
                        return Vec::new();
                    }
                }
                Axis::Itself => {
                    if !self.charge(1) {
                        return Vec::new();
                    }
                    candidates.push(node);
                }
                Axis::Parent => {
                    if !self.charge(1) {
                        return Vec::new();
                    }
                    candidates.extend(self.doc.parent(node));
                }
                Axis::Attribute => {
                    if let Node::Element(e) = node {
                        let count = self.doc.elements[e].attributes.len();
                        if !self.charge(count) {
                            return Vec::new();
                        }
                        candidates.extend((0..count).map(|i| Node::Attribute(e, i)));
                    }
                }
            }
            candidates.retain(|&c| self.test(&step.test, step.axis, c));
            for predicate in &step.predicates {
                if self.budget.get() == 0 {
                    return Vec::new();
                }
                let size = candidates.len();
                let mut kept = Vec::new();
                for (i, &c) in candidates.iter().enumerate() {
                    if self.budget.get() == 0 {
                        return Vec::new();
                    }
                    let pass = match self.expr(predicate, c, i + 1, size) {
                        Value::Num(n) => n == (i + 1) as f64,
                        v => self.boolean(&v),
                    };
                    if pass {
                        kept.push(c);
                    }
                }
                candidates = kept;
            }
            out.extend(candidates);
        }
        out.sort();
        out.dedup();
        out
    }

    /// Deduplicated O(N) descendant / descendant-or-self step when no
    /// predicates depend on per-context-node `position()` / `last()`.
    fn step_descendants_dedup(&self, step: &Step, nodes: &[Node]) -> Vec<Node> {
        let mut out = Vec::new();
        let mut stack: Vec<Node> = Vec::new();
        let include_self = step.axis == Axis::DescendantOrSelf;

        // Single-node fast path (the common case inside predicates like
        // `//a[.//b]`): a tree DFS from one node never revisits a node, so no
        // visited bitmap is needed or allocated.
        if nodes.len() == 1 {
            let start = nodes[0];
            if include_self {
                if !self.charge(1) {
                    return Vec::new();
                }
                if self.test(&step.test, step.axis, start) {
                    out.push(start);
                }
            }
            stack.extend(self.doc.children(start).iter().rev().copied());
            while let Some(n) = stack.pop() {
                if !self.charge(1) {
                    return Vec::new();
                }
                if self.test(&step.test, step.axis, n) {
                    out.push(n);
                }
                stack.extend(self.doc.children(n).iter().rev().copied());
            }
            return out;
        }

        // Multi-node deduplication using lazily allocated epoch-stamped
        // scratch buffers (O(1) reset per call, zero per-call allocation).
        let mut seen_elem = self.seen_elem.borrow_mut();
        let mut seen_text = self.seen_text.borrow_mut();
        if seen_elem.len() < self.doc.elements.len() {
            seen_elem.resize(self.doc.elements.len(), 0);
        }
        if seen_text.len() < self.doc.texts.len() {
            seen_text.resize(self.doc.texts.len(), 0);
        }
        let mut epoch = self.visit_epoch.get().wrapping_add(1);
        if epoch == 0 {
            seen_elem.fill(0);
            seen_text.fill(0);
            epoch = 1;
        }
        self.visit_epoch.set(epoch);
        let mut seen_root = false;

        let mark =
            |n: Node, seen_root: &mut bool, seen_elem: &mut [u32], seen_text: &mut [u32]| -> bool {
                match n {
                    Node::Root => !std::mem::replace(seen_root, true),
                    Node::Element(e) => std::mem::replace(&mut seen_elem[e], epoch) != epoch,
                    Node::Text(t) => std::mem::replace(&mut seen_text[t], epoch) != epoch,
                    Node::Attribute(..) => true,
                }
            };

        for &start in nodes {
            if self.budget.get() == 0 {
                return Vec::new();
            }
            if include_self {
                if mark(start, &mut seen_root, &mut seen_elem, &mut seen_text) {
                    if !self.charge(1) {
                        return Vec::new();
                    }
                    if self.test(&step.test, step.axis, start) {
                        out.push(start);
                    }
                    stack.extend(self.doc.children(start).iter().rev().copied());
                }
            } else {
                stack.extend(self.doc.children(start).iter().rev().copied());
            }
            while let Some(n) = stack.pop() {
                if !mark(n, &mut seen_root, &mut seen_elem, &mut seen_text) {
                    continue;
                }
                if !self.charge(1) {
                    return Vec::new();
                }
                if self.test(&step.test, step.axis, n) {
                    out.push(n);
                }
                stack.extend(self.doc.children(n).iter().rev().copied());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    fn test(&self, test: &NodeTest, axis: Axis, node: Node) -> bool {
        match test {
            NodeTest::Node => true,
            NodeTest::Text => matches!(node, Node::Text(_)),
            NodeTest::Name(want) => {
                let is_principal = match axis {
                    Axis::Attribute => {
                        let name = self.doc.name(node);
                        matches!(node, Node::Attribute(..))
                            && name != "xmlns"
                            && !name.starts_with("xmlns:")
                    }
                    _ => matches!(node, Node::Element(_)),
                };
                is_principal && self.name_matches(want, node)
            }
        }
    }

    fn name_matches(&self, want: &str, node: Node) -> bool {
        let name = self.doc.name(node);
        let local = name.rsplit_once(':').map_or(name, |(_, l)| l);
        match want.split_once(':') {
            None => want == "*" || want == local,
            Some((prefix, want_local)) => {
                // If the rule bound `xmlns:prefix=uri`, match by resolved XML
                // namespace URI so prefix substitution (e.g. `<x:Envelope
                // xmlns:x="...">` or default `xmlns="..."`) cannot evade the
                // rule. Without a rule binding, preserve literal prefix matching.
                if let Some((_, want_uri)) = self.xmlns.iter().rev().find(|(p, _)| p == prefix) {
                    self.doc.ns_uri(node) == Some(want_uri.as_str())
                        && (want_local == "*" || want_local == local)
                } else if want_local == "*" {
                    name.split_once(':').is_some_and(|(p, _)| p == prefix)
                } else {
                    want == name
                }
            }
        }
    }

    fn string(&self, value: &Value) -> String {
        match value {
            Value::Nodes(n) => n.first().map(|&n| self.string_value(n)).unwrap_or_default(),
            Value::Str(s) => s.clone(),
            Value::Num(n) => number_string(*n),
            Value::Bool(b) => b.to_string(),
        }
    }

    fn number(&self, value: &Value) -> f64 {
        match value {
            Value::Num(n) => *n,
            Value::Bool(true) => 1.0,
            Value::Bool(false) => 0.0,
            Value::Str(s) => s.trim().parse().unwrap_or(f64::NAN),
            Value::Nodes(_) => self.string(value).trim().parse().unwrap_or(f64::NAN),
        }
    }

    fn boolean(&self, value: &Value) -> bool {
        match value {
            Value::Nodes(n) => !n.is_empty(),
            Value::Str(s) => !s.is_empty(),
            Value::Num(n) => *n != 0.0 && !n.is_nan(),
            Value::Bool(b) => *b,
        }
    }

    /// XPath 1.0's comparison (3.4) in O(N + M): a node-set compares true when
    /// any pair of string/numeric values from left and right satisfies `op`.
    fn compare(&self, left: &Value, op: Op, right: &Value) -> bool {
        let numeric = matches!(op, Op::Lt | Op::Le | Op::Gt | Op::Ge)
            || matches!(left, Value::Num(_))
            || matches!(right, Value::Num(_));
        let boolean = matches!(left, Value::Bool(_)) || matches!(right, Value::Bool(_));
        if boolean && matches!(op, Op::Eq | Op::Ne) {
            return (self.boolean(left) == self.boolean(right)) == (op == Op::Eq);
        }
        let collect = |v: &Value| -> Vec<String> {
            match v {
                Value::Nodes(ns) => {
                    let mut out = Vec::with_capacity(ns.len());
                    for &n in ns {
                        if self.budget.get() == 0 {
                            return Vec::new();
                        }
                        out.push(self.string_value(n));
                    }
                    out
                }
                v => vec![self.string(v)],
            }
        };
        let ls = collect(left);
        let rs = collect(right);
        if self.budget.get() == 0 || ls.is_empty() || rs.is_empty() {
            return false;
        }
        if !self.charge(ls.len().saturating_add(rs.len())) {
            return false;
        }
        if !numeric {
            return match op {
                Op::Eq => {
                    let (small, large) = if ls.len() <= rs.len() {
                        (&ls, &rs)
                    } else {
                        (&rs, &ls)
                    };
                    let set: HashSet<&str> = small.iter().map(String::as_str).collect();
                    large.iter().any(|s| set.contains(s.as_str()))
                }
                // Exists (l, r) with l != r iff either side has >= 2 distinct
                // values or their sole values differ.
                Op::Ne => {
                    let l0 = ls[0].as_str();
                    let r0 = rs[0].as_str();
                    l0 != r0 || ls[1..].iter().any(|s| s != l0) || rs[1..].iter().any(|s| s != r0)
                }
                _ => false,
            };
        }
        let parse_nums = |vals: &[String]| -> (bool, Vec<f64>) {
            let mut has_nan = false;
            let mut nums = Vec::with_capacity(vals.len());
            for s in vals {
                let n = s.trim().parse::<f64>().unwrap_or(f64::NAN);
                if n.is_nan() {
                    has_nan = true;
                } else {
                    nums.push(normalize_zero(n));
                }
            }
            (has_nan, nums)
        };
        let (l_nan, l_nums) = parse_nums(&ls);
        let (r_nan, r_nums) = parse_nums(&rs);
        match op {
            Op::Ne => {
                // In IEEE 754 / XPath 1.0, NaN != x is true for every x (both
                // sides are already known non-empty).
                if l_nan || r_nan {
                    return true;
                }
                let l0 = l_nums[0];
                let r0 = r_nums[0];
                l0 != r0
                    || l_nums[1..].iter().any(|&x| x != l0)
                    || r_nums[1..].iter().any(|&x| x != r0)
            }
            Op::Eq => {
                if l_nums.is_empty() || r_nums.is_empty() {
                    return false;
                }
                let (small, large) = if l_nums.len() <= r_nums.len() {
                    (&l_nums, &r_nums)
                } else {
                    (&r_nums, &l_nums)
                };
                let set: HashSet<u64> = small.iter().map(|&n| n.to_bits()).collect();
                large.iter().any(|&n| set.contains(&n.to_bits()))
            }
            Op::Lt | Op::Le => {
                let (Some(&min_l), Some(&max_r)) = (
                    l_nums.iter().min_by(|a, b| a.total_cmp(b)),
                    r_nums.iter().max_by(|a, b| a.total_cmp(b)),
                ) else {
                    return false;
                };
                if op == Op::Lt {
                    min_l < max_r
                } else {
                    min_l <= max_r
                }
            }
            Op::Gt | Op::Ge => {
                let (Some(&max_l), Some(&min_r)) = (
                    l_nums.iter().max_by(|a, b| a.total_cmp(b)),
                    r_nums.iter().min_by(|a, b| a.total_cmp(b)),
                ) else {
                    return false;
                };
                if op == Op::Gt {
                    max_l > min_r
                } else {
                    max_l >= min_r
                }
            }
            Op::Or | Op::And => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn select(xpath: &str, body: &str) -> Vec<String> {
        let doc = Document::parse(body.as_bytes());
        XPath::parse(xpath)
            .unwrap_or_else(|| panic!("{xpath}"))
            .select(&doc)
    }

    const BOOKS: &str = "<?xml version=\"1.0\"?><bookstore>\
        <book category=\"COOKING\"><title lang=\"en\">Italian</title><price>30.00</price></book>\
        <book category=\"WEB\"><title lang=\"en\">XML</title><price>39.95</price></book>\
        <book category=\"WEB\"><title>Empty</title><price/></book></bookstore>";

    #[test]
    fn paths_select_nodes_by_name_axis_and_predicate() {
        assert_eq!(
            select("/bookstore/book/price[text()]", BOOKS),
            ["30.00", "39.95"]
        );
        assert_eq!(
            select("/bookstore/book[@category='WEB']/title", BOOKS),
            ["XML", "Empty"]
        );
        assert_eq!(select("//title/@lang", BOOKS), ["en", "en"]);
        assert_eq!(select("/bookstore/book[2]/price", BOOKS), ["39.95"]);
        assert_eq!(select("/bookstore/book[last()]/title", BOOKS), ["Empty"]);
        assert_eq!(select("//book[price > 35]/title", BOOKS), ["XML"]);
        assert_eq!(
            select("//*[local-name()='title' and @lang]", BOOKS),
            ["Italian", "XML"]
        );
        assert_eq!(select("count(//book)", BOOKS), ["3"]);
        assert_eq!(
            select("/bookstore/book[1]/title | //price[. = '39.95']", BOOKS),
            ["Italian", "39.95"]
        );
        assert_eq!(
            select("//book[title='XML']/../book[1]/@category", BOOKS),
            ["COOKING"]
        );
        assert_eq!(
            select(
                "//bookstore/*[local-name()='some-tag']",
                "<bookstore><some-tag>aaa</some-tag><x/><some-tag>bbb</some-tag></bookstore>"
            ),
            ["aaa", "bbb"]
        );
        assert_eq!(
            select(
                "/root/a[@b='c']",
                "<root><a b=\"c\">evil</a><a b=\"d\">ok</a></root>"
            ),
            ["evil"]
        );
    }

    #[test]
    fn a_prefix_matches_as_written() {
        let body = "<s:Envelope xmlns:s=\"http://soap/\"><s:Body><x>1</x></s:Body></s:Envelope>";
        assert_eq!(select("/s:Envelope/s:Body/x", body), ["1"]);
        assert_eq!(select("/s:*/Body", body), ["1"]);
        assert!(select("/t:Envelope", body).is_empty());
    }

    #[test]
    fn the_work_is_bounded() {
        // Every `a` asks for every `a` of the document: past the budget
        // the whole text is the one value.
        let body = format!("<r>{}</r>", "<a>x</a>".repeat(20_000));
        assert_eq!(select("//a[count(//a) > 1]", &body), ["x".repeat(20_000)]);
        // Nesting past the tree's depth keeps its text.
        let deep = format!("{}t{}", "<a>".repeat(200), "</a>".repeat(200));
        assert_eq!(select("/a", &deep), ["t"]);
    }

    #[test]
    fn what_is_not_read_is_refused() {
        for xpath in [
            "/a[",
            "/a/following::b",
            "/a]",
            "",
            &"(".repeat(100),
            "/a[evil()]",
            "/a[contains('a')]",
            "/a[string('a','b')]",
            &format!("{}1=1", "1=1 or ".repeat(4_000)),
        ] {
            assert!(XPath::parse(xpath).is_none(), "{xpath}");
        }
    }

    #[test]
    fn nodeset_comparison_is_linear_and_exact() {
        let mut body = String::from("<r>");
        for i in 0..1500 {
            body.push_str(&format!("<a>{i}</a>"));
        }
        body.push_str("<b>1499</b><b>-1</b></r>");
        let started = std::time::Instant::now();
        assert_eq!(select("/r[//a = //b]/b[1]", &body), ["1499"]);
        assert_eq!(select("/r[//a != //b]/b[1]", &body), ["1499"]);
        assert_eq!(select("/r[//a < //b]/b[1]", &body), ["1499"]);
        assert!(select("/r[//a < -5]/b[1]", &body).is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn string_value_and_nested_descendants_are_bounded() {
        // Large text inside nested elements: repeated string_value must hit char_budget quickly.
        let chunk = "x".repeat(4000);
        let mut body = String::from("<r>");
        for _ in 0..64 {
            body.push_str(&format!("<a>{chunk}</a>"));
        }
        body.push_str("</r>");
        let started = std::time::Instant::now();
        let out = select("//*[string(.)='nope']", &body);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        // Either bounded fallback or empty; never slow.
        let _ = out;

        // Deduplicated descendant chain `//a//b` stays linear on nested `<a>` trees.
        let deep = format!("{}<b/>{}", "<a>".repeat(60), "</a>".repeat(60));
        let started = std::time::Instant::now();
        assert_eq!(select("//a//b", &deep).len(), 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn budget_fallback_preserves_attribute_values() {
        let body = format!("<r evil=\"UNION SELECT\">{}</r>", "<a>x</a>".repeat(20_000));
        let vals = select("//a[count(//a) > 1]", &body);
        assert!(
            vals.iter().any(|v| v == "UNION SELECT"),
            "fallback must include attribute values: {vals:?}"
        );
    }

    #[test]
    fn latin1_entity_attributes_malformed_salvage_and_truncated_xml() {
        // ISO-8859-1 attribute with entities (raw byte 0xe9 preserved via PUA stand-in).
        let latin1 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a v=\"caf\xe9 &lt;script&gt;\">ok</a>";
        let doc = Document::parse(latin1);
        let vals = XPath::parse("/a/@v").unwrap().select(&doc);
        assert_eq!(vals.len(), 1);
        assert_eq!(
            wafi_inspect::bytes::request_bytes(&vals[0]).as_ref(),
            b"caf\xe9 <script>"
        );

        // Malformed trailing attribute still salvages prior valid attribute.
        let salvaged = Document::parse(b"<a ok=\"' OR 1=1--\" bad=unquoted>t</a>");
        let vals = XPath::parse("/a/@ok").unwrap().select(&salvaged);
        assert_eq!(vals, ["' OR 1=1--"]);

        // Truncated XML flushes pending text before EOF.
        let trunc = Document::parse(b"<order><item>UNION SELECT 1");
        let vals = XPath::parse("/order/item").unwrap().select(&trunc);
        assert_eq!(vals, ["UNION SELECT 1"]);
    }

    #[test]
    fn xmlns_binding_prevents_prefix_substitution_evasion() {
        let body = "<x:Envelope xmlns:x=\"http://soap/\"><x:Body>evil</x:Body></x:Envelope>";
        let doc = Document::parse(body.as_bytes());
        let xp = XPath::parse("/s:Envelope/s:Body").unwrap();
        let xmlns = vec![("s".to_string(), "http://soap/".to_string())];
        assert_eq!(xp.select_with_namespaces(&doc, &xmlns), ["evil"]);

        // Default namespace binding also resolves to the bound URI.
        let def_body = "<Envelope xmlns=\"http://soap/\"><Body>evil2</Body></Envelope>";
        let def_doc = Document::parse(def_body.as_bytes());
        assert_eq!(xp.select_with_namespaces(&def_doc, &xmlns), ["evil2"]);

        // Different URI does not match.
        let other = "<s:Envelope xmlns:s=\"http://other/\"><s:Body>ok</s:Body></s:Envelope>";
        let other_doc = Document::parse(other.as_bytes());
        assert!(xp.select_with_namespaces(&other_doc, &xmlns).is_empty());
    }

    #[test]
    fn extended_xpath_functions_work() {
        let body = "<s:root xmlns:s=\"http://ns/\"><item>foo-bar</item></s:root>";
        assert_eq!(
            select("/*[namespace-uri()='http://ns/']/item", body),
            ["foo-bar"]
        );
        assert_eq!(
            select("/root/item[concat('foo','-bar')=.]", body),
            ["foo-bar"]
        );
        assert_eq!(
            select("/root/item[substring-before(.,'-')='foo']", body),
            ["foo-bar"]
        );
        assert_eq!(
            select("/root/item[substring-after(.,'-')='bar']", body),
            ["foo-bar"]
        );
        assert_eq!(
            select("/root/item[substring(.,2,3)='oo-']", body),
            ["foo-bar"]
        );
        assert_eq!(
            select("/root/item[translate(.,'fb','FB')='Foo-Bar']", body),
            ["foo-bar"]
        );
    }

    #[test]
    fn utf16_documents_work_with_xpath() {
        let text = "<order><item>secret</item></order>";
        let mut utf16le = vec![0xFFu8, 0xFE];
        for u in text.encode_utf16() {
            utf16le.extend_from_slice(&u.to_le_bytes());
        }
        let doc = Document::parse(&utf16le);
        assert_eq!(
            XPath::parse("/order/item").unwrap().select(&doc),
            ["secret"]
        );

        let mut utf16be_no_bom = Vec::new();
        for u in text.encode_utf16() {
            utf16be_no_bom.extend_from_slice(&u.to_be_bytes());
        }
        let ct = vec!["application/xml; charset=utf-16be".to_string()];
        let doc_be = Document::parse_with_content_types(&utf16be_no_bom, &ct);
        assert_eq!(
            XPath::parse("/order/item").unwrap().select(&doc_be),
            ["secret"]
        );
    }

    #[test]
    fn large_xmlns_is_interned_and_predicate_descendants_stay_linear() {
        let big_uri = format!("http://example.com/{}", "a".repeat(32_000));
        let body = format!("<r xmlns=\"{big_uri}\">{}</r>", "<x/>".repeat(16_000));
        let started = std::time::Instant::now();
        let doc = Document::parse(body.as_bytes());
        assert_eq!(doc.ns_uris.len(), 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));

        // Flat document with predicate descendant step `//a[.//b]` must not
        // allocate O(N) bitmaps per candidate element.
        let flat = format!("<r>{}<a/></r>", "<a>1</a>".repeat(25_000));
        let flat_doc = Document::parse(flat.as_bytes());
        let started = std::time::Instant::now();
        assert!(XPath::parse("//a[.//b]")
            .unwrap()
            .select(&flat_doc)
            .is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    /// Hostile documents (any bytes of XML's alphabet) build a tree and
    /// evaluate without a panic.
    #[test]
    fn hostile_documents_do_not_panic() {
        let alphabet = b"<>/=\"'&;#x:ab!?[]- \n\xc3\xa9";
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let paths: Vec<XPath> = [
            "//a",
            "/a/b[@x='1']",
            "//*[local-name()='b']/..",
            "//text()",
            "count(//b)",
        ]
        .iter()
        .map(|x| XPath::parse(x).unwrap())
        .collect();
        for _ in 0..3000 {
            let mut doc = Vec::new();
            for _ in 0..(seed % 64) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                doc.push(alphabet[(seed % alphabet.len() as u64) as usize]);
            }
            let tree = Document::parse(&doc);
            for path in &paths {
                let _ = path.select(&tree);
            }
        }
    }
}
