//! XPath for `XML:` targets other than `XML:/*` and `XML://@*` (which the
//! resolver answers from the flattened body): v3 evaluates the expression
//! with libxml2 over the document tree and inspects each node it selects,
//! an element by its text (`xmlNodeGetContent`), an attribute by its value.
//!
//! This is XPath 1.0's location paths (`/`, `//`, `.`, `..`, the `child`,
//! `descendant`, `descendant-or-self`, `self`, `parent` and `attribute`
//! axes, name tests, `*`, `text()`, `node()`), unions, and predicates with
//! positions, comparisons, `and`, `or` and the functions rules use
//! (`local-name`, `name`, `string`, `contains`, `starts-with`, `count`,
//! `position`, `last`, `not`, `normalize-space`, `string-length`, `true`,
//! `false`). The tree is built from the body when such a target is read;
//! no entity is expanded. A name test with a prefix matches the name as
//! written (the rule's `xmlns` is not consulted); one without a prefix
//! matches the local name in any namespace (libxml2 matches no namespace
//! only: this inspects more, never less). An expression outside this subset
//! selects nothing and is reported when the rules load.
//!
//! The work is bounded: elements nested deeper than [`MAX_TREE_DEPTH`]
//! give their text to their ancestor, and past [`budget`] node visits an
//! expression selects the whole document's text instead (one value: what
//! the expression would have selected is in it).

use crate::xml::{Event, Reader};

/// Expressions nested deeper than this are not read.
const MAX_DEPTH: usize = 32;

/// Elements nested deeper than this are not nodes of their own.
const MAX_TREE_DEPTH: usize = 64;

/// The node visits an expression may make over a document of `nodes`.
fn budget(nodes: usize) -> usize {
    1_000_000 + 64 * nodes
}

/// A document element, its attributes and children.
struct Element {
    name: String,
    attributes: Vec<(String, String)>,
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
pub(crate) struct Document {
    elements: Vec<Element>,
    texts: Vec<String>,
    /// Text nodes' parents.
    text_parent: Vec<usize>,
    root_children: Vec<Node>,
}

impl Document {
    /// The tree of `body`, as far as it can be read: content after an
    /// error is left out.
    pub(crate) fn parse(body: &[u8]) -> Self {
        let body = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body);
        let mut doc = Document {
            elements: Vec::new(),
            texts: Vec::new(),
            text_parent: Vec::new(),
            root_children: Vec::new(),
        };
        let mut reader = Reader::new(body);
        let mut open: Vec<usize> = Vec::new();
        // Elements open below MAX_TREE_DEPTH, not in the tree.
        let mut skipped = 0usize;
        let mut text = String::new();
        loop {
            let event = match reader.next_event() {
                Ok(Event::Eof) | Err(_) => break,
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
                    let mut attributes = Vec::new();
                    for attr in tag.attributes() {
                        let Ok(attr) = attr else { break };
                        let key = String::from_utf8_lossy(attr.key).into_owned();
                        let value = attr
                            .normalized_value()
                            .map(|v| v.into_owned())
                            .unwrap_or_else(|_| crate::bytes::text(attr.value));
                        attributes.push((key, value));
                    }
                    let parent = open.last().copied();
                    match parent {
                        Some(p) => doc.elements[p].children.push(Node::Element(id)),
                        None => doc.root_children.push(Node::Element(id)),
                    }
                    doc.elements.push(Element {
                        name,
                        attributes,
                        children: Vec::new(),
                        parent,
                    });
                    open.push(id);
                }
                Event::End(_) => {
                    open.pop();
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

    /// A node's string value: an element's text, all of it, in order.
    fn string_value(&self, node: Node) -> String {
        match node {
            Node::Attribute(e, i) => self.elements[e].attributes[i].1.clone(),
            Node::Text(t) => self.texts[t].clone(),
            Node::Root | Node::Element(_) => {
                let mut out = String::new();
                let mut stack: Vec<Node> = self.children(node).iter().rev().copied().collect();
                while let Some(n) = stack.pop() {
                    match n {
                        Node::Text(t) => out.push_str(&self.texts[t]),
                        Node::Element(_) => stack.extend(self.children(n).iter().rev()),
                        _ => {}
                    }
                }
                out
            }
        }
    }

    fn name(&self, node: Node) -> &str {
        match node {
            Node::Element(e) => &self.elements[e].name,
            Node::Attribute(e, i) => &self.elements[e].attributes[i].0,
            _ => "",
        }
    }

    /// Descendants of `node` in document order (not `node`).
    fn descendants(&self, node: Node, out: &mut Vec<Node>) {
        let mut stack: Vec<Node> = self.children(node).iter().rev().copied().collect();
        while let Some(n) = stack.pop() {
            out.push(n);
            stack.extend(self.children(n).iter().rev());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Axis {
    Child,
    Descendant,
    DescendantOrSelf,
    SelfAxis,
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
}

impl Parser {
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
            let right = self.binary(level + 1)?;
            left = Expr::Binary(Box::new(left), op, Box::new(right));
        }
        Some(left)
    }

    fn union(&mut self) -> Option<Expr> {
        let mut parts = vec![self.path_expr()?];
        while self.eat(&Token::Pipe) {
            parts.push(self.path_expr()?);
        }
        Some(if parts.len() == 1 {
            parts.pop()?
        } else {
            Expr::Union(parts)
        })
    }

    fn path_expr(&mut self) -> Option<Expr> {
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
                Some(Expr::Call(name, args))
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
        if self.eat(&Token::Dot) {
            return Some(Step {
                axis: Axis::SelfAxis,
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
                "self" => Axis::SelfAxis,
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
        };
        let expr = parser.expr()?;
        (parser.pos == parser.tokens.len()).then_some(Self(expr))
    }

    /// The string values of what the expression selects, in document
    /// order.
    pub(crate) fn select(&self, doc: &Document) -> Vec<String> {
        let nodes = doc.elements.len() + doc.texts.len();
        let eval = Eval {
            doc,
            budget: std::cell::Cell::new(budget(nodes)),
        };
        let value = eval.expr(&self.0, Node::Root, 1, 1);
        if eval.budget.get() == 0 {
            return vec![doc.string_value(Node::Root)];
        }
        match value {
            Value::Nodes(nodes) => nodes.into_iter().map(|n| doc.string_value(n)).collect(),
            Value::Str(s) => vec![s],
            Value::Num(n) => vec![number_string(n)],
            Value::Bool(b) => vec![b.to_string()],
        }
    }
}

fn number_string(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        n.to_string()
    }
}

struct Eval<'d> {
    doc: &'d Document,
    /// Node visits left; at 0 every step selects nothing.
    budget: std::cell::Cell<usize>,
}

impl Eval<'_> {
    fn expr(&self, expr: &Expr, context: Node, position: usize, size: usize) -> Value {
        match expr {
            Expr::Literal(s) => Value::Str(s.clone()),
            Expr::Number(n) => Value::Num(*n),
            Expr::Path { absolute, steps } => {
                let start = if *absolute { Node::Root } else { context };
                let mut nodes = vec![start];
                for step in steps {
                    nodes = self.step(step, &nodes);
                }
                Value::Nodes(nodes)
            }
            Expr::Union(parts) => {
                let mut nodes = Vec::new();
                for part in parts {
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
                match op {
                    Op::Or => Value::Bool(
                        self.boolean(&l)
                            || self.boolean(&self.expr(right, context, position, size)),
                    ),
                    Op::And => Value::Bool(
                        self.boolean(&l)
                            && self.boolean(&self.expr(right, context, position, size)),
                    ),
                    _ => Value::Bool(self.compare(
                        &l,
                        *op,
                        &self.expr(right, context, position, size),
                    )),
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
            None => self.doc.string_value(context),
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
            "string" => Value::Str(string_arg(0)),
            "contains" => Value::Bool(string_arg(0).contains(&string_arg(1))),
            "starts-with" => Value::Bool(string_arg(0).starts_with(&string_arg(1))),
            "normalize-space" => Value::Str(
                string_arg(0)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            "string-length" => Value::Num(string_arg(0).chars().count() as f64),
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
        let mut out = Vec::new();
        for &node in nodes {
            if self.budget.get() == 0 {
                return Vec::new();
            }
            let mut candidates = Vec::new();
            match step.axis {
                Axis::Child => candidates.extend_from_slice(self.doc.children(node)),
                Axis::Descendant => self.doc.descendants(node, &mut candidates),
                Axis::DescendantOrSelf => {
                    candidates.push(node);
                    self.doc.descendants(node, &mut candidates);
                }
                Axis::SelfAxis => candidates.push(node),
                Axis::Parent => candidates.extend(self.doc.parent(node)),
                Axis::Attribute => {
                    if let Node::Element(e) = node {
                        candidates.extend(
                            (0..self.doc.elements[e].attributes.len())
                                .map(|i| Node::Attribute(e, i)),
                        );
                    }
                }
            }
            let left = self.budget.get();
            if candidates.len() >= left {
                self.budget.set(0);
                return Vec::new();
            }
            self.budget.set(left - candidates.len());
            candidates.retain(|&c| self.test(&step.test, step.axis, c));
            for predicate in &step.predicates {
                let size = candidates.len();
                let kept: Vec<Node> = candidates
                    .iter()
                    .enumerate()
                    .filter(|&(i, &c)| match self.expr(predicate, c, i + 1, size) {
                        Value::Num(n) => n == (i + 1) as f64,
                        v => self.boolean(&v),
                    })
                    .map(|(_, &c)| c)
                    .collect();
                candidates = kept;
            }
            out.extend(candidates);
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
                        matches!(node, Node::Attribute(..))
                            && !self.doc.name(node).starts_with("xmlns")
                    }
                    _ => matches!(node, Node::Element(_)),
                };
                is_principal && self.name_matches(want, node)
            }
        }
    }

    fn name_matches(&self, want: &str, node: Node) -> bool {
        let name = self.doc.name(node);
        match want.split_once(':') {
            None => want == "*" || want == name.rsplit_once(':').map_or(name, |(_, l)| l),
            Some((prefix, "*")) => name.split_once(':').is_some_and(|(p, _)| p == prefix),
            Some(_) => want == name,
        }
    }

    fn string(&self, value: &Value) -> String {
        match value {
            Value::Nodes(n) => n
                .first()
                .map(|&n| self.doc.string_value(n))
                .unwrap_or_default(),
            Value::Str(s) => s.clone(),
            Value::Num(n) => number_string(*n),
            Value::Bool(b) => b.to_string(),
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

    /// XPath 1.0's comparison (3.4): a node-set compares by any of its
    /// nodes' string values.
    fn compare(&self, left: &Value, op: Op, right: &Value) -> bool {
        let strings = |v: &Value| -> Vec<String> {
            match v {
                Value::Nodes(n) => n.iter().map(|&n| self.doc.string_value(n)).collect(),
                v => vec![self.string(v)],
            }
        };
        let numeric = matches!(op, Op::Lt | Op::Le | Op::Gt | Op::Ge)
            || matches!(left, Value::Num(_))
            || matches!(right, Value::Num(_));
        let boolean = matches!(left, Value::Bool(_)) || matches!(right, Value::Bool(_));
        if boolean && matches!(op, Op::Eq | Op::Ne) {
            return (self.boolean(left) == self.boolean(right)) == (op == Op::Eq);
        }
        let ls = strings(left);
        let rs = strings(right);
        ls.iter().any(|l| {
            rs.iter().any(|r| {
                if numeric {
                    let (a, b) = (
                        l.trim().parse::<f64>().unwrap_or(f64::NAN),
                        r.trim().parse::<f64>().unwrap_or(f64::NAN),
                    );
                    match op {
                        Op::Eq => a == b,
                        Op::Ne => a != b,
                        Op::Lt => a < b,
                        Op::Le => a <= b,
                        Op::Gt => a > b,
                        _ => a >= b,
                    }
                } else {
                    (l == r) == (op == Op::Eq)
                }
            })
        })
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
        for xpath in ["/a[", "/a/following::b", "/a]", "", &"(".repeat(100)] {
            assert!(XPath::parse(xpath).is_none(), "{xpath}");
        }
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
