//! `@validateDTD`: ModSecurity v3's DTD validation of the XML request body
//! (`operators/validate_dtd.cc`, libxml2's `xmlValidateDtd`). The operand is
//! a DTD file, read when the rules load (a file that cannot be read fails
//! the load, as v3's `init`). The rule matches when the body is not valid
//! against it, and also, as in v3, when there is no document to validate
//! (no XML body, one that is not well formed, SecParseXmlIntoArgs OnlyArgs)
//! or the DTD could not be read.
//!
//! The DTD is read as written: element type declarations (`EMPTY`, `ANY`,
//! mixed and element content), attribute-list declarations (every type and
//! default), entity and notation declarations and comments. A parameter
//! entity reference or a conditional section is not expanded: the DTD
//! counts as one that could not be read, so every request matches (fails
//! closed). The document is validated as it streams: element content models
//! run as automata over the children (linear in the children, whatever the
//! model), and no entity is ever expanded.

use std::collections::{HashMap, HashSet};

use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};
use crate::xml::{Event, Reader};

/// Nesting deeper than this in a content model fails the DTD's load.
const MAX_MODEL_DEPTH: usize = 64;

/// Total particles across one content model; bounds NFA states to O(1) KB.
const MAX_MODEL_PARTICLES: usize = 1024;

/// Nesting deeper than this in the document is not validated (a match).
const MAX_DOCUMENT_DEPTH: usize = 1024;

/// XML 1.0 §2.3 white space (`S ::= (#x20 | #x9 | #xD | #xA)+`).
fn is_xml_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Whether `name` is an ASCII-compatible non-UTF-8 encoding (e.g. ISO-8859-1,
/// Windows-1252) allowed by `parse_xml_body`.
fn is_non_utf8_single_byte_encoding(name: &[u8]) -> bool {
    let norm: String = name
        .iter()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase() as char)
        .collect();
    !norm.is_empty() && !matches!(norm.as_str(), "UTF8" | "USASCII" | "ASCII")
}

/// The `@validateDTD` operator.
pub struct ValidateDtdOperator {
    /// The DTD, or why it could not be read.
    dtd: std::result::Result<Dtd, String>,
}

impl ValidateDtdOperator {
    /// The operator of the DTD file `path`.
    pub fn new(path: &str) -> Result<Self> {
        let path = path.trim();
        let text = std::fs::read(path)
            .map_err(|e| Error::parse(format!("XML: File not found: {path}. {e}"), ""))?;
        Ok(Self {
            dtd: Dtd::parse(&text),
        })
    }

    /// Whether `document` (an XML body the XML processor read without an
    /// error, with a tree) is invalid against the DTD, or the DTD could not
    /// be read. `None` for the document: there is no tree (a match).
    pub fn rejects(&self, document: Option<&[u8]>) -> bool {
        match (&self.dtd, document) {
            (Ok(dtd), Some(document)) => !dtd.validates(document),
            _ => true,
        }
    }
}

impl Operator for ValidateDtdOperator {
    /// The engine runs this operator against the transaction's document
    /// ([`ValidateDtdOperator::rejects`]); a value alone has no tree.
    fn execute(&self, _value: &str) -> OperatorResult {
        OperatorResult {
            matched: true,
            ..OperatorResult::default()
        }
    }

    fn name(&self) -> &'static str {
        "validateDTD"
    }

    fn as_validate_dtd(&self) -> Option<&ValidateDtdOperator> {
        Some(self)
    }
}

/// An element type's content (`<!ELEMENT name content>`).
enum Content {
    Empty,
    Any,
    /// `(#PCDATA | a | b)*`: text and these children, in any order.
    Mixed(HashSet<u32>),
    /// Element content: the children follow the automaton; text is only
    /// blanks.
    Children(Nfa),
}

#[derive(Clone)]
enum AttrType {
    Cdata,
    Id,
    IdRef,
    IdRefs,
    Entity,
    Entities,
    NmToken,
    NmTokens,
    /// An enumeration, or `NOTATION (...)`.
    OneOf(Vec<String>),
}

#[derive(Clone)]
enum AttrDefault {
    Required,
    Implied,
    Fixed(String),
    Value,
}

#[derive(Clone)]
struct AttrDecl {
    kind: AttrType,
    default: AttrDefault,
}

/// A DTD as read.
struct Dtd {
    /// Element names to their symbol in the automata.
    symbols: HashMap<String, u32>,
    elements: HashMap<u32, Content>,
    /// Per element symbol, its attributes by name (the first declaration
    /// of each binds, as XML 1.0 3.3 says).
    attributes: HashMap<u32, HashMap<String, AttrDecl>>,
    /// Unparsed entities (`NDATA`), which ENTITY attributes name.
    unparsed: HashSet<String>,
}

/// An automaton over child element symbols (Thompson's construction), with
/// each state's epsilon closure precomputed.
struct Nfa {
    /// Per state, the symbol it reads and the state that follows.
    step: Vec<Option<(u32, usize)>>,
    /// Per state, its outgoing epsilon transitions (O(S) total edges).
    eps: Vec<Vec<usize>>,
    start: usize,
    accept: usize,
}

/// A content particle as written.
enum Particle {
    Name(u32),
    Seq(Vec<(Particle, u8)>),
    Choice(Vec<(Particle, u8)>),
}

impl Nfa {
    fn new(particle: &(Particle, u8)) -> Self {
        let mut step = Vec::new();
        let mut eps: Vec<Vec<usize>> = Vec::new();
        let (start, accept) = Self::fragment(particle, &mut step, &mut eps);
        Self {
            step,
            eps,
            start,
            accept,
        }
    }

    fn state(step: &mut Vec<Option<(u32, usize)>>, eps: &mut Vec<Vec<usize>>) -> usize {
        step.push(None);
        eps.push(Vec::new());
        step.len() - 1
    }

    /// The fragment of `particle` with its occurrence (`?`, `*`, `+` or 0):
    /// its start and end states.
    fn fragment(
        (particle, occurrence): &(Particle, u8),
        step: &mut Vec<Option<(u32, usize)>>,
        eps: &mut Vec<Vec<usize>>,
    ) -> (usize, usize) {
        let (s, e) = match particle {
            Particle::Name(symbol) => {
                let (s, e) = (Self::state(step, eps), Self::state(step, eps));
                step[s] = Some((*symbol, e));
                (s, e)
            }
            Particle::Seq(items) => {
                let s = Self::state(step, eps);
                let mut end = s;
                for item in items {
                    let (is, ie) = Self::fragment(item, step, eps);
                    eps[end].push(is);
                    end = ie;
                }
                (s, end)
            }
            Particle::Choice(items) => {
                let (s, e) = (Self::state(step, eps), Self::state(step, eps));
                for item in items {
                    let (is, ie) = Self::fragment(item, step, eps);
                    eps[s].push(is);
                    eps[ie].push(e);
                }
                (s, e)
            }
        };
        if *occurrence == 0 {
            return (s, e);
        }
        let (os, oe) = (Self::state(step, eps), Self::state(step, eps));
        eps[os].push(s);
        eps[e].push(oe);
        if matches!(occurrence, b'?' | b'*') {
            eps[os].push(oe);
        }
        if matches!(occurrence, b'*' | b'+') {
            eps[e].push(s);
        }
        (os, oe)
    }

    /// Expand `stack` over outgoing epsilon transitions into `set` in O(S).
    fn expand_eps(&self, set: &mut [bool], stack: &mut Vec<usize>) {
        while let Some(state) = stack.pop() {
            for &next in &self.eps[state] {
                if !std::mem::replace(&mut set[next], true) {
                    stack.push(next);
                }
            }
        }
    }

    /// The states before any child.
    fn initial(&self, dfs_stack: &mut Vec<usize>) -> Vec<bool> {
        let mut set = vec![false; self.step.len()];
        dfs_stack.clear();
        set[self.start] = true;
        dfs_stack.push(self.start);
        self.expand_eps(&mut set, dfs_stack);
        set
    }

    /// The states after `symbol` in O(S) using reusable scratch buffers;
    /// returns false when no state remains.
    fn advance(
        &self,
        set: &mut Vec<bool>,
        next: &mut Vec<bool>,
        dfs_stack: &mut Vec<usize>,
        symbol: Option<u32>,
    ) -> bool {
        next.clear();
        next.resize(self.step.len(), false);
        dfs_stack.clear();
        for (state, &on) in set.iter().enumerate() {
            if let (true, Some((want, to))) = (on, self.step[state]) {
                if Some(want) == symbol && !std::mem::replace(&mut next[to], true) {
                    dfs_stack.push(to);
                }
            }
        }
        let any = !dfs_stack.is_empty();
        if any {
            self.expand_eps(next, dfs_stack);
        }
        std::mem::swap(set, next);
        any
    }
}

/// The DTD's text, read a declaration at a time.
struct Scanner<'a> {
    text: &'a [u8],
    pos: usize,
}

type Parsed<T> = std::result::Result<T, String>;

impl<'a> Scanner<'a> {
    fn blanks(&mut self) -> bool {
        let start = self.pos;
        while self.text.get(self.pos).is_some_and(|&b| is_xml_space(b)) {
            self.pos += 1;
        }
        self.pos > start
    }

    fn eat(&mut self, literal: &str) -> bool {
        let found = self.text[self.pos..].starts_with(literal.as_bytes());
        if found {
            self.pos += literal.len();
        }
        found
    }

    fn expect(&mut self, literal: &str) -> Parsed<()> {
        self.blanks();
        if self.eat(literal) {
            Ok(())
        } else {
            Err(format!("expected {literal:?} at byte {}", self.pos))
        }
    }

    /// Past `end`.
    fn skip_past(&mut self, end: &str) -> Parsed<()> {
        match self.text[self.pos..]
            .windows(end.len())
            .position(|w| w == end.as_bytes())
        {
            Some(i) => {
                self.pos += i + end.len();
                Ok(())
            }
            None => Err(format!("{end:?} missing")),
        }
    }

    fn name(&mut self) -> Parsed<String> {
        self.blanks();
        let start = self.pos;
        while self
            .text
            .get(self.pos)
            .is_some_and(|&b| !b.is_ascii_whitespace() && !b"()|,?*+>\"'%&;<=#[]".contains(&b))
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected a name at byte {start}"));
        }
        String::from_utf8(self.text[start..self.pos].to_vec())
            .map_err(|_| "a name not UTF-8".into())
    }

    /// A quoted literal's text.
    fn quoted(&mut self) -> Parsed<String> {
        self.blanks();
        let quote = *self.text.get(self.pos).ok_or("a literal missing")?;
        if quote != b'"' && quote != b'\'' {
            return Err(format!("expected a quoted literal at byte {}", self.pos));
        }
        let start = self.pos + 1;
        let end = self.text[start..]
            .iter()
            .position(|&b| b == quote)
            .ok_or("an unterminated literal")?;
        self.pos = start + end + 1;
        let text = String::from_utf8_lossy(&self.text[start..start + end]).into_owned();
        // A parameter entity reference in a literal is not expanded.
        if text.contains('%') {
            return Err("a parameter entity reference in a literal".into());
        }
        Ok(text)
    }

    fn peek(&mut self) -> Option<u8> {
        self.blanks();
        self.text.get(self.pos).copied()
    }

    fn occurrence(&mut self) -> u8 {
        match self.text.get(self.pos) {
            Some(&b) if matches!(b, b'?' | b'*' | b'+') => {
                self.pos += 1;
                b
            }
            _ => 0,
        }
    }
}

impl Dtd {
    fn parse(text: &[u8]) -> std::result::Result<Self, String> {
        let mut dtd = Dtd {
            symbols: HashMap::new(),
            elements: HashMap::new(),
            attributes: HashMap::new(),
            unparsed: HashSet::new(),
        };
        let mut s = Scanner { text, pos: 0 };
        // A text declaration may open an external DTD.
        if s.eat("<?xml") {
            s.skip_past("?>")?;
        }
        loop {
            s.blanks();
            if s.pos >= text.len() {
                return Ok(dtd);
            }
            if s.eat("<!--") {
                s.skip_past("-->")?;
            } else if s.eat("<?") {
                s.skip_past("?>")?;
            } else if s.eat("<!ELEMENT") && s.blanks() {
                let name = s.name()?;
                let symbol = dtd.symbol(&name);
                let content = dtd.content(&mut s)?;
                s.expect(">")?;
                // A repeated declaration is a validity error libxml2
                // reports; the first one stands.
                dtd.elements.entry(symbol).or_insert(content);
            } else if s.eat("<!ATTLIST") && s.blanks() {
                let element = s.name()?;
                let symbol = dtd.symbol(&element);
                while s.peek() != Some(b'>') {
                    let name = s.name()?;
                    let decl = dtd.attribute(&mut s)?;
                    dtd.attributes
                        .entry(symbol)
                        .or_default()
                        .entry(name)
                        .or_insert(decl);
                }
                s.expect(">")?;
            } else if s.eat("<!ENTITY") && s.blanks() {
                let parameter = s.eat("%") && s.blanks();
                let name = s.name()?;
                if matches!(s.peek(), Some(b'"' | b'\'')) {
                    s.quoted()?;
                } else {
                    external_id(&mut s)?;
                    if !parameter && s.peek() != Some(b'>') {
                        s.blanks();
                        if !s.eat("NDATA") {
                            return Err("expected NDATA".into());
                        }
                        s.name()?;
                        dtd.unparsed.insert(name);
                    }
                }
                s.expect(">")?;
            } else if s.eat("<!NOTATION") && s.blanks() {
                s.name()?;
                s.blanks();
                if s.eat("PUBLIC") {
                    s.quoted()?;
                    if matches!(s.peek(), Some(b'"' | b'\'')) {
                        s.quoted()?;
                    }
                } else if s.eat("SYSTEM") {
                    s.quoted()?;
                } else {
                    return Err("expected PUBLIC or SYSTEM".into());
                }
                s.expect(">")?;
            } else {
                // A parameter entity reference, a conditional section, or
                // not a declaration at all.
                return Err(format!("not read at byte {}", s.pos));
            }
        }
    }

    fn symbol(&mut self, name: &str) -> u32 {
        let next = u32::try_from(self.symbols.len()).unwrap_or(u32::MAX);
        *self.symbols.entry(name.to_string()).or_insert(next)
    }

    fn content(&mut self, s: &mut Scanner<'_>) -> Parsed<Content> {
        s.blanks();
        if s.eat("EMPTY") {
            return Ok(Content::Empty);
        }
        if s.eat("ANY") {
            return Ok(Content::Any);
        }
        s.expect("(")?;
        if s.peek() == Some(b'#') {
            s.expect("#PCDATA")?;
            let mut names = HashSet::new();
            while s.peek() == Some(b'|') {
                s.pos += 1;
                let name = s.name()?;
                names.insert(self.symbol(&name));
            }
            s.expect(")")?;
            // `(#PCDATA)` may be followed by `*`; with names it must be.
            if !s.eat("*") && !names.is_empty() {
                return Err("expected * after a mixed content list".into());
            }
            return Ok(Content::Mixed(names));
        }
        let mut particles = 0usize;
        let group = self.group(s, 0, &mut particles)?;
        let occurrence = s.occurrence();
        Ok(Content::Children(Nfa::new(&(group, occurrence))))
    }

    /// A choice or sequence, its `(` read.
    fn group(
        &mut self,
        s: &mut Scanner<'_>,
        depth: usize,
        particles: &mut usize,
    ) -> Parsed<Particle> {
        if depth > MAX_MODEL_DEPTH {
            return Err("a content model nested too deep".into());
        }
        let mut items = Vec::new();
        let mut separator = None;
        loop {
            *particles += 1;
            if *particles > MAX_MODEL_PARTICLES {
                return Err("a content model with too many particles".into());
            }
            let particle = if s.peek() == Some(b'(') {
                s.pos += 1;
                self.group(s, depth + 1, particles)?
            } else {
                let name = s.name()?;
                Particle::Name(self.symbol(&name))
            };
            items.push((particle, s.occurrence()));
            match s.peek() {
                Some(b')') => {
                    s.pos += 1;
                    break;
                }
                Some(c @ (b',' | b'|')) if separator.is_none_or(|sep| sep == c) => {
                    separator = Some(c);
                    s.pos += 1;
                }
                _ => return Err(format!("unexpected byte in a content model at {}", s.pos)),
            }
        }
        Ok(if separator == Some(b'|') {
            Particle::Choice(items)
        } else {
            Particle::Seq(items)
        })
    }

    fn attribute(&mut self, s: &mut Scanner<'_>) -> Parsed<AttrDecl> {
        s.blanks();
        let kind = if s.peek() == Some(b'(') {
            AttrType::OneOf(enumeration(s)?)
        } else {
            match s.name()?.as_str() {
                "CDATA" => AttrType::Cdata,
                "ID" => AttrType::Id,
                "IDREF" => AttrType::IdRef,
                "IDREFS" => AttrType::IdRefs,
                "ENTITY" => AttrType::Entity,
                "ENTITIES" => AttrType::Entities,
                "NMTOKEN" => AttrType::NmToken,
                "NMTOKENS" => AttrType::NmTokens,
                "NOTATION" => AttrType::OneOf(enumeration(s)?),
                other => return Err(format!("unknown attribute type {other}")),
            }
        };
        let default = match s.peek() {
            Some(b'#') => {
                s.pos += 1;
                match s.name()?.as_str() {
                    "REQUIRED" => AttrDefault::Required,
                    "IMPLIED" => AttrDefault::Implied,
                    "FIXED" => AttrDefault::Fixed(s.quoted()?),
                    other => return Err(format!("unknown attribute default #{other}")),
                }
            }
            _ => {
                s.quoted()?;
                AttrDefault::Value
            }
        };
        Ok(AttrDecl { kind, default })
    }

    /// Whether `document` is valid against the DTD (libxml2's
    /// `xmlValidateDtd`: the root's name is not checked against a DOCTYPE).
    fn validates(&self, document: &[u8]) -> bool {
        struct Open<'d> {
            content: &'d Content,
            /// The automaton's states (element content).
            states: Vec<bool>,
        }
        let document = document.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(document);
        // XML 1.0 §2.2 forbids C0 controls other than TAB, LF, and CR.
        if document
            .iter()
            .any(|&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
        {
            return false;
        }
        let mut reader = Reader::new(document);
        let mut stack: Vec<Open<'_>> = Vec::new();
        let mut ids: HashSet<String> = HashSet::new();
        let mut refs: Vec<String> = Vec::new();
        let mut seen_root = false;
        let mut single_byte_encoding = false;
        // Reusable NFA scratch buffers: O(S) per child tag, zero per-tag allocs.
        let mut nfa_next: Vec<bool> = Vec::new();
        let mut nfa_dfs: Vec<usize> = Vec::new();
        loop {
            let Ok(event) = reader.next_event() else {
                return false;
            };
            match event {
                Event::Start(tag) => {
                    let Ok(name) = std::str::from_utf8(tag.name()) else {
                        return false;
                    };
                    let symbol = self.symbols.get(name).copied();
                    if let Some(parent) = stack.last_mut() {
                        let allowed = match parent.content {
                            Content::Empty => false,
                            Content::Any => true,
                            Content::Mixed(names) => symbol.is_some_and(|s| names.contains(&s)),
                            Content::Children(nfa) => {
                                nfa.advance(&mut parent.states, &mut nfa_next, &mut nfa_dfs, symbol)
                            }
                        };
                        if !allowed {
                            return false;
                        }
                    } else if std::mem::replace(&mut seen_root, true) {
                        return false;
                    }
                    let Some(content) = symbol.and_then(|s| self.elements.get(&s)) else {
                        return false;
                    };
                    let declared = symbol.and_then(|s| self.attributes.get(&s));
                    if !self.attributes_valid(&tag, declared, &mut ids, &mut refs) {
                        return false;
                    }
                    if stack.len() >= MAX_DOCUMENT_DEPTH {
                        return false;
                    }
                    let states = match content {
                        Content::Children(nfa) => nfa.initial(&mut nfa_dfs),
                        _ => Vec::new(),
                    };
                    stack.push(Open { content, states });
                }
                Event::End(_) => {
                    let Some(open) = stack.pop() else {
                        return false;
                    };
                    if let Content::Children(nfa) = open.content {
                        if !open.states[nfa.accept] {
                            return false;
                        }
                    }
                }
                Event::Text(text) => {
                    let blank = text.iter().all(|&b| is_xml_space(b));
                    match stack.last().map(|open| open.content) {
                        Some(Content::Empty) => return false,
                        Some(Content::Children(_)) | None if !blank => return false,
                        _ => {}
                    }
                }
                Event::CData(_) | Event::Ref(_) => {
                    if matches!(
                        stack.last().map(|open| open.content),
                        Some(Content::Empty | Content::Children(_)) | None
                    ) {
                        return false;
                    }
                }
                Event::Decl { version, encoding } => {
                    if !stack.is_empty() || seen_root || version != Some(b"1.0") {
                        return false;
                    }
                    if let Some(enc) = encoding {
                        single_byte_encoding = is_non_utf8_single_byte_encoding(enc);
                    }
                }
                Event::DocType(_) => {
                    if !stack.is_empty() || seen_root {
                        return false;
                    }
                }
                Event::Comment | Event::Pi => {
                    // XML 1.0 §3.2: an EMPTY element must have no content at
                    // all (not even comments or processing instructions).
                    if matches!(stack.last().map(|open| open.content), Some(Content::Empty)) {
                        return false;
                    }
                }
                Event::Eof => break,
            }
        }
        if !single_byte_encoding {
            let Ok(text) = std::str::from_utf8(document) else {
                return false;
            };
            if text.chars().any(|c| matches!(c, '\u{FFFE}' | '\u{FFFF}')) {
                return false;
            }
        }
        seen_root && stack.is_empty() && refs.iter().all(|r| ids.contains(r))
    }

    /// Whether a start tag's attributes are declared and valid, and its
    /// required ones there.
    fn attributes_valid(
        &self,
        tag: &crate::xml::Tag<'_>,
        declared: Option<&HashMap<String, AttrDecl>>,
        ids: &mut HashSet<String>,
        refs: &mut Vec<String>,
    ) -> bool {
        let mut given: Vec<&str> = Vec::new();
        for attr in tag.attributes() {
            let Ok(attr) = attr else {
                return false;
            };
            let (Ok(name), Ok(value)) = (std::str::from_utf8(attr.key), attr.normalized_value())
            else {
                return false;
            };
            let Some(decl) = declared.and_then(|d| d.get(name)) else {
                return false;
            };
            given.push(name);
            let raw = value.as_ref();
            // Match libxml2 `xmlValidateDtd` post-parse validation: non-CDATA
            // single-value types and `#FIXED` must not carry leading, trailing,
            // or internal padding spaces, and list types must be single-space
            // separated non-empty tokens without leading/trailing/double spaces.
            let valid = match &decl.kind {
                AttrType::Cdata => true,
                AttrType::Id => is_name(raw) && ids.insert(raw.to_string()),
                AttrType::IdRef => {
                    refs.push(raw.to_string());
                    is_name(raw)
                }
                AttrType::IdRefs => {
                    if raw.is_empty() {
                        false
                    } else {
                        let mut ok = true;
                        for tok in raw.split(' ') {
                            if !is_name(tok) {
                                ok = false;
                                break;
                            }
                            refs.push(tok.to_string());
                        }
                        ok
                    }
                }
                AttrType::Entity => self.unparsed.contains(raw),
                AttrType::Entities => {
                    !raw.is_empty() && raw.split(' ').all(|t| self.unparsed.contains(t))
                }
                AttrType::NmToken => is_nmtoken(raw),
                AttrType::NmTokens => !raw.is_empty() && raw.split(' ').all(is_nmtoken),
                AttrType::OneOf(values) => values.contains(&raw.to_string()),
            };
            let fixed = match &decl.default {
                AttrDefault::Fixed(fixed) => *fixed == raw,
                _ => true,
            };
            if !valid || !fixed {
                return false;
            }
        }
        // Every required attribute given.
        declared.is_none_or(|d| {
            d.iter().all(|(name, a)| {
                !matches!(a.default, AttrDefault::Required) || given.contains(&name.as_str())
            })
        })
    }
}

/// `SYSTEM "x"` or `PUBLIC "p" "x"`.
fn external_id(s: &mut Scanner<'_>) -> Parsed<()> {
    s.blanks();
    if s.eat("SYSTEM") {
        s.quoted()?;
    } else if s.eat("PUBLIC") {
        s.quoted()?;
        s.quoted()?;
    } else {
        return Err(format!("expected an external identifier at byte {}", s.pos));
    }
    Ok(())
}

/// `(a | b | c)`.
fn enumeration(s: &mut Scanner<'_>) -> Parsed<Vec<String>> {
    s.expect("(")?;
    let mut values = Vec::new();
    loop {
        s.blanks();
        let start = s.pos;
        while s
            .text
            .get(s.pos)
            .is_some_and(|&b| !b.is_ascii_whitespace() && !b"|)".contains(&b))
        {
            s.pos += 1;
        }
        if s.pos == start {
            return Err("an empty enumeration value".into());
        }
        values.push(String::from_utf8_lossy(&s.text[start..s.pos]).into_owned());
        match s.peek() {
            Some(b'|') => s.pos += 1,
            Some(b')') => {
                s.pos += 1;
                return Ok(values);
            }
            _ => return Err("an unterminated enumeration".into()),
        }
    }
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '\u{b7}')
}

/// An XML Name (approximately: letters, `_` or `:` first).
fn is_name(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_' || c == ':')
        && chars.all(is_name_char)
}

fn is_nmtoken(text: &str) -> bool {
    !text.is_empty() && text.chars().all(is_name_char)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOAP: &str = "<!-- example -->\n\
        <!ELEMENT Envelope (Header?,Body)>\n\
        <!ELEMENT Header (#PCDATA)>\n\
        <!ELEMENT Body (getInput)>\n\
        <!ELEMENT getInput (id)>\n\
        <!ELEMENT id (#PCDATA)>\n\
        <!ATTLIST id type CDATA #REQUIRED>";

    fn valid(dtd: &str, doc: &str) -> bool {
        Dtd::parse(dtd.as_bytes())
            .unwrap()
            .validates(doc.as_bytes())
    }

    #[test]
    fn a_document_follows_the_content_models() {
        let ok = "<?xml version=\"1.0\"?><!DOCTYPE Envelope SYSTEM \"x.dtd\">\
            <Envelope>\n <Body><getInput><id type=\"string\">1</id></getInput></Body></Envelope>";
        assert!(valid(SOAP, ok));
        assert!(valid(
            SOAP,
            &ok.replace("<Body>", "<Header>h</Header><Body>")
        ));
        // An undeclared element, a missing required attribute, an
        // undeclared attribute, children out of order or missing, text in
        // element content.
        for bad in [
            ok.replace("Body>", "xBody>"),
            ok.replace(" type=\"string\"", ""),
            ok.replace("type=", "kind=\"k\" type="),
            ok.replace("<Body>", "<Body><Header/>"),
            ok.replace("<getInput><id type=\"string\">1</id></getInput>", ""),
            ok.replace("<Body>", "<Body>text"),
        ] {
            assert!(!valid(SOAP, &bad), "{bad}");
        }
    }

    #[test]
    fn content_models_run_in_linear_time() {
        // `(a*, a*)*` backtracks exponentially; the automaton does not.
        let dtd = "<!ELEMENT r ((a*, a*)*, b)><!ELEMENT a EMPTY><!ELEMENT b EMPTY>";
        let doc = format!("<r>{}<c/></r>", "<a/>".repeat(20_000));
        assert!(!valid(dtd, &doc));
        let doc = format!("<r>{}<b/></r>", "<a/>".repeat(20_000));
        assert!(valid(dtd, &doc));
    }

    #[test]
    fn attribute_types_are_checked() {
        let dtd = "<!ELEMENT r (e*)><!ELEMENT e EMPTY>\
            <!ATTLIST e id ID #IMPLIED ref IDREF #IMPLIED k (x|y) 'x' f CDATA #FIXED 'v'>";
        assert!(valid(dtd, "<r><e id='a' k='y'/><e ref='a' f='v'/></r>"));
        for bad in [
            "<r><e id='a'/><e id='a'/></r>",
            "<r><e ref='b'/></r>",
            "<r><e k='z'/></r>",
            "<r><e f='w'/></r>",
            "<r><e id='1a'/></r>",
            "<r><e>t</e></r>",
        ] {
            assert!(!valid(dtd, bad), "{bad}");
        }
    }

    #[test]
    fn a_dtd_that_cannot_be_read_is_refused() {
        for dtd in [
            "<!ATLIST id type CDATA #REQUIRED>",
            "<!ENTITY % p \"<!ELEMENT a ANY>\"> %p;",
            "<![INCLUDE[<!ELEMENT a ANY>]]>",
            "<!ELEMENT a (b,c|d)>",
            &format!("<!ELEMENT a {}b{}>", "(".repeat(100), ")".repeat(100)),
        ] {
            assert!(Dtd::parse(dtd.as_bytes()).is_err(), "{dtd}");
        }
    }

    /// Hostile documents (any bytes of XML's alphabet) are validated
    /// without a panic.
    #[test]
    fn hostile_documents_do_not_panic() {
        let dtd = Dtd::parse(b"<!ELEMENT a (b*,(a|c)?)><!ELEMENT b (#PCDATA|a)*><!ELEMENT c EMPTY><!ATTLIST a x ID #IMPLIED y IDREFS #IMPLIED>").unwrap();
        let alphabet = b"<>/=\"'&;#xabcy:! \n\xc3\xa9";
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..3000 {
            let mut doc = Vec::new();
            for _ in 0..(seed % 64) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                doc.push(alphabet[(seed % alphabet.len() as u64) as usize]);
            }
            let _ = dtd.validates(&doc);
            let _ = Dtd::parse(&doc);
        }
    }
}
