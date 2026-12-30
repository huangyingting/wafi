//! The spec text format: one statement a line (docs/semantic-declarative-engine.md §1.2).
//!
//! Parsed into an AST here; `compile.rs` resolves names and builds the tables.

use crate::{SpecError, Tier};

/// Nesting cap for parenthesised patterns and regular expressions in a spec.
/// Specs are trusted, but the compiler is fuzzed and must not overflow a stack.
pub(crate) const MAX_NESTING: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TokSrc {
    Lit(Vec<u8>, bool),
    Re(Vec<u8>, bool),
    Plugin(String),
}

#[derive(Debug, Clone)]
pub(crate) struct TokenDef {
    pub kind: String,
    pub src: TokSrc,
    pub open: Option<String>,
    pub close: Option<String>,
    pub goto: Option<String>,
    pub skip: bool,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct ModeDef {
    pub name: String,
    pub tokens: Vec<TokenDef>,
}

#[derive(Debug, Clone)]
pub(crate) struct SetDef {
    pub name: String,
    pub ci: bool,
    pub words: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub(crate) struct CtxDef {
    pub name: String,
    pub mode: String,
    pub stack: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Pat {
    Kind(String),
    KindSet(String, String),
    Text(Vec<u8>),
    Any,
    AnyRun,
    Escape,
    Start,
    End,
    Seq(Vec<Pat>),
    Alt(Vec<Pat>),
    Opt(Box<Pat>),
    Star(Box<Pat>),
    Plus(Box<Pat>),
    Group(String, Option<Box<Pat>>),
    Ref(String),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Cond {
    Whole,
    Balanced,
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone)]
pub(crate) struct RuleDef {
    pub tier: Tier,
    pub construct: String,
    pub contexts: Vec<String>,
    pub conds: Vec<Cond>,
    pub pat: Pat,
    pub line: usize,
}

/// One `expect` line: a sample and the verdict the spec must give it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// `None`: the sample must give no finding.
    pub tier: Option<Tier>,
    pub construct: Option<String>,
    pub input: Vec<u8>,
    pub line: usize,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SpecAst {
    pub name: String,
    pub limit_scan: Option<usize>,
    pub limit_tokens: Option<usize>,
    pub limit_depth: Option<usize>,
    pub sets: Vec<SetDef>,
    pub modes: Vec<ModeDef>,
    pub contexts: Vec<CtxDef>,
    pub defs: Vec<(String, Pat, usize)>,
    pub rules: Vec<RuleDef>,
    pub expects: Vec<Expect>,
}

#[derive(Debug, Clone, PartialEq)]
enum W {
    Id(String),
    Num(usize),
    Str(Vec<u8>, bool),
    Re(Vec<u8>, bool),
    P(u8),
    Dot,
    Ellipsis,
    Arrow,
}

fn err(line: usize, msg: impl Into<String>) -> SpecError {
    SpecError {
        line,
        msg: msg.into(),
    }
}

fn is_id_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_id_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Split one line into words. `#` starts a comment outside strings and regexes.
fn words(src: &[u8], line: usize) -> Result<Vec<W>, SpecError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < src.len() {
        let b = src[i];
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if b == b'"' {
            i += 1;
            let mut s = Vec::new();
            loop {
                let Some(&c) = src.get(i) else {
                    return Err(err(line, "unterminated string"));
                };
                i += 1;
                match c {
                    b'"' => break,
                    b'\\' => {
                        let Some(&e) = src.get(i) else {
                            return Err(err(line, "unterminated escape"));
                        };
                        i += 1;
                        match e {
                            b'n' => s.push(b'\n'),
                            b't' => s.push(b'\t'),
                            b'r' => s.push(b'\r'),
                            b'0' => s.push(0),
                            b'x' => {
                                let hi = src.get(i).copied().and_then(hex_val);
                                let lo = src.get(i + 1).copied().and_then(hex_val);
                                match (hi, lo) {
                                    (Some(h), Some(l)) => s.push(h << 4 | l),
                                    _ => return Err(err(line, "bad \\x escape")),
                                }
                                i += 2;
                            }
                            other => s.push(other),
                        }
                    }
                    c => s.push(c),
                }
            }
            let ci = src.get(i) == Some(&b'i') && src.get(i + 1).is_none_or(|c| !is_id_char(*c));
            if ci {
                i += 1;
            }
            out.push(W::Str(s, ci));
            continue;
        }
        if b == b'/' {
            i += 1;
            let mut s = Vec::new();
            loop {
                let Some(&c) = src.get(i) else {
                    return Err(err(line, "unterminated regular expression"));
                };
                i += 1;
                match c {
                    b'/' => break,
                    b'\\' => {
                        let Some(&e) = src.get(i) else {
                            return Err(err(line, "unterminated escape"));
                        };
                        i += 1;
                        s.push(b'\\');
                        s.push(e);
                    }
                    c => s.push(c),
                }
            }
            let ci = src.get(i) == Some(&b'i') && src.get(i + 1).is_none_or(|c| !is_id_char(*c));
            if ci {
                i += 1;
            }
            out.push(W::Re(s, ci));
            continue;
        }
        if b == b'-' && src.get(i + 1) == Some(&b'>') {
            out.push(W::Arrow);
            i += 2;
            continue;
        }
        if b == b'.' {
            if src[i..].starts_with(b"...") {
                out.push(W::Ellipsis);
                i += 3;
            } else {
                out.push(W::Dot);
                i += 1;
            }
            continue;
        }
        if b.is_ascii_digit() {
            let st = i;
            while i < src.len() && src[i].is_ascii_digit() {
                i += 1;
            }
            let txt = std::str::from_utf8(&src[st..i]).unwrap_or("0");
            let n = txt
                .parse::<usize>()
                .map_err(|_| err(line, "number too large"))?;
            out.push(W::Num(n));
            continue;
        }
        if is_id_start(b) {
            let st = i;
            while i < src.len() && is_id_char(src[i]) {
                i += 1;
            }
            out.push(W::Id(String::from_utf8_lossy(&src[st..i]).into_owned()));
            continue;
        }
        if b"()|?*+{}<>@^$=:,".contains(&b) {
            out.push(W::P(b));
            i += 1;
            continue;
        }
        return Err(err(line, format!("unexpected character {:?}", b as char)));
    }
    Ok(out)
}

struct Cur<'a> {
    w: &'a [W],
    i: usize,
    line: usize,
}

impl<'a> Cur<'a> {
    fn peek(&self) -> Option<&'a W> {
        self.w.get(self.i)
    }
    fn next(&mut self) -> Option<&'a W> {
        let w = self.w.get(self.i);
        self.i += 1;
        w
    }
    fn id(&mut self, what: &str) -> Result<String, SpecError> {
        match self.next() {
            Some(W::Id(s)) => Ok(s.clone()),
            _ => Err(err(self.line, format!("expected {what}"))),
        }
    }
    fn eat_p(&mut self, p: u8) -> bool {
        if self.peek() == Some(&W::P(p)) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn at_end(&self) -> bool {
        self.i >= self.w.len()
    }
}

fn parse_tier(s: &str, line: usize) -> Result<Tier, SpecError> {
    match s {
        "low" => Ok(Tier::Low),
        "medium" => Ok(Tier::Medium),
        "high" => Ok(Tier::High),
        _ => Err(err(line, format!("unknown tier {s:?}"))),
    }
}

fn parse_alt(c: &mut Cur<'_>, depth: usize) -> Result<Pat, SpecError> {
    if depth > MAX_NESTING {
        return Err(err(c.line, "pattern nested too deeply"));
    }
    let mut alts = vec![parse_seq(c, depth)?];
    while c.eat_p(b'|') {
        alts.push(parse_seq(c, depth)?);
    }
    Ok(if alts.len() == 1 {
        alts.pop().unwrap_or(Pat::Seq(Vec::new()))
    } else {
        Pat::Alt(alts)
    })
}

fn parse_seq(c: &mut Cur<'_>, depth: usize) -> Result<Pat, SpecError> {
    let mut items = Vec::new();
    while let Some(w) = c.peek() {
        if matches!(w, W::P(b'|' | b')' | b'}')) {
            break;
        }
        let mut atom = parse_atom(c, depth)?;
        loop {
            if c.eat_p(b'?') {
                atom = Pat::Opt(Box::new(atom));
            } else if c.eat_p(b'*') {
                atom = Pat::Star(Box::new(atom));
            } else if c.eat_p(b'+') {
                atom = Pat::Plus(Box::new(atom));
            } else {
                break;
            }
        }
        items.push(atom);
    }
    Ok(if items.len() == 1 {
        items.pop().unwrap_or(Pat::Seq(Vec::new()))
    } else {
        Pat::Seq(items)
    })
}

fn parse_atom(c: &mut Cur<'_>, depth: usize) -> Result<Pat, SpecError> {
    let line = c.line;
    match c.next() {
        Some(W::P(b'(')) => {
            let p = parse_alt(c, depth + 1)?;
            if !c.eat_p(b')') {
                return Err(err(line, "expected `)`"));
            }
            Ok(p)
        }
        Some(W::P(b'{')) => {
            let kind = c.id("a token kind after `{`")?;
            let inner = if c.peek() == Some(&W::P(b'}')) {
                None
            } else {
                Some(Box::new(parse_alt(c, depth + 1)?))
            };
            if !c.eat_p(b'}') {
                return Err(err(line, "expected `}`"));
            }
            Ok(Pat::Group(kind, inner))
        }
        Some(W::P(b'<')) => {
            let name = c.id("a def name after `<`")?;
            if !c.eat_p(b'>') {
                return Err(err(line, "expected `>`"));
            }
            Ok(Pat::Ref(name))
        }
        Some(W::Id(k)) => {
            if c.eat_p(b':') {
                let set = c.id("a set name after `:`")?;
                Ok(Pat::KindSet(k.clone(), set))
            } else {
                Ok(Pat::Kind(k.clone()))
            }
        }
        Some(W::Str(s, _)) => {
            if s.is_empty() {
                return Err(err(line, "empty text in a pattern"));
            }
            Ok(Pat::Text(s.to_ascii_lowercase()))
        }
        Some(W::Dot) => Ok(Pat::Any),
        Some(W::Ellipsis) => Ok(Pat::AnyRun),
        Some(W::P(b'@')) => Ok(Pat::Escape),
        Some(W::P(b'^')) => Ok(Pat::Start),
        Some(W::P(b'$')) => Ok(Pat::End),
        other => Err(err(line, format!("unexpected {other:?} in a pattern"))),
    }
}

fn parse_pattern(c: &mut Cur<'_>) -> Result<Pat, SpecError> {
    let p = parse_alt(c, 0)?;
    if !c.at_end() {
        return Err(err(c.line, "trailing input after the pattern"));
    }
    Ok(p)
}

/// Parse a spec into its AST.
pub(crate) fn parse(src: &str) -> Result<SpecAst, SpecError> {
    let mut ast = SpecAst::default();
    let mut cur_mode: Option<usize> = None;
    for (n, raw) in src.lines().enumerate() {
        let line = n + 1;
        let ws = words(raw.as_bytes(), line)?;
        if ws.is_empty() {
            continue;
        }
        let mut c = Cur { w: &ws, i: 0, line };
        let kw = c.id("a statement keyword")?;
        match kw.as_str() {
            "language" => {
                ast.name = c.id("a language name")?;
            }
            "limit" => {
                let what = c.id("scan, tokens or depth")?;
                let Some(W::Num(v)) = c.next() else {
                    return Err(err(line, "expected a number"));
                };
                let slot = match what.as_str() {
                    "scan" => &mut ast.limit_scan,
                    "tokens" => &mut ast.limit_tokens,
                    "depth" => &mut ast.limit_depth,
                    _ => return Err(err(line, format!("unknown limit {what:?}"))),
                };
                *slot = Some(*v);
            }
            "set" => {
                let name = c.id("a set name")?;
                let mut ci = false;
                if c.peek() == Some(&W::Id("ci".into())) {
                    ci = true;
                    c.i += 1;
                }
                let mut words = Vec::new();
                while let Some(w) = c.next() {
                    match w {
                        W::Id(s) => words.push(s.as_bytes().to_vec()),
                        W::Str(s, _) if !s.is_empty() => words.push(s.clone()),
                        W::Num(v) => words.push(v.to_string().into_bytes()),
                        _ => return Err(err(line, "expected a word in a set")),
                    }
                }
                if let Some(s) = ast.sets.iter_mut().find(|s| s.name == name) {
                    if s.ci != ci {
                        return Err(err(line, "set continued with a different `ci`"));
                    }
                    s.words.extend(words);
                } else {
                    ast.sets.push(SetDef { name, ci, words });
                }
            }
            "mode" => {
                let name = c.id("a mode name")?;
                if ast.modes.iter().any(|m| m.name == name) {
                    return Err(err(line, format!("mode {name:?} declared twice")));
                }
                ast.modes.push(ModeDef {
                    name,
                    tokens: Vec::new(),
                });
                cur_mode = Some(ast.modes.len() - 1);
            }
            "token" => {
                let Some(m) = cur_mode else {
                    return Err(err(line, "token outside a mode"));
                };
                let kind = c.id("a token kind")?;
                let src = match c.next() {
                    Some(W::Str(s, ci)) if !s.is_empty() => TokSrc::Lit(s.clone(), *ci),
                    Some(W::Re(s, ci)) => TokSrc::Re(s.clone(), *ci),
                    Some(W::Id(p)) if p == "plugin" => TokSrc::Plugin(c.id("a plugin name")?),
                    _ => return Err(err(line, "expected a literal, /regex/ or `plugin NAME`")),
                };
                let mut def = TokenDef {
                    kind,
                    src,
                    open: None,
                    close: None,
                    goto: None,
                    skip: false,
                    line,
                };
                while let Some(w) = c.next() {
                    match w {
                        W::Id(s) if s == "open" => def.open = Some(c.id("a group name")?),
                        W::Id(s) if s == "close" => def.close = Some(c.id("a group name")?),
                        W::Id(s) if s == "skip" => def.skip = true,
                        W::Arrow => def.goto = Some(c.id("a mode name")?),
                        other => return Err(err(line, format!("unexpected {other:?}"))),
                    }
                }
                if def.open.is_some() && def.close.is_some() {
                    return Err(err(line, "a token cannot both open and close"));
                }
                if def.skip && (def.open.is_some() || def.close.is_some()) {
                    return Err(err(line, "a skipped token cannot open or close a group"));
                }
                ast.modes[m].tokens.push(def);
            }
            "context" => {
                let name = c.id("a context name")?;
                if c.id("`mode`")? != "mode" {
                    return Err(err(line, "expected `mode`"));
                }
                let mode = c.id("a mode name")?;
                let mut stack = Vec::new();
                if !c.at_end() {
                    if c.id("`stack`")? != "stack" {
                        return Err(err(line, "expected `stack`"));
                    }
                    while !c.at_end() {
                        stack.push(c.id("a group name")?);
                    }
                }
                ast.contexts.push(CtxDef {
                    name,
                    mode,
                    stack,
                    line,
                });
            }
            "def" => {
                let name = c.id("a def name")?;
                if !c.eat_p(b'=') {
                    return Err(err(line, "expected `=`"));
                }
                let p = parse_pattern(&mut c)?;
                ast.defs.push((name, p, line));
            }
            "rule" => {
                let tier = parse_tier(&c.id("a tier")?, line)?;
                let construct = c.id("a construct name")?;
                if c.id("`in`")? != "in" {
                    return Err(err(line, "expected `in`"));
                }
                let mut contexts = vec![c.id("a context name")?];
                while c.eat_p(b',') {
                    contexts.push(c.id("a context name")?);
                }
                let mut conds = Vec::new();
                if c.peek() == Some(&W::Id("where".into())) {
                    c.i += 1;
                    loop {
                        let cond = c.id("a condition")?;
                        conds.push(match cond.as_str() {
                            "whole" => Cond::Whole,
                            "balanced" => Cond::Balanced,
                            "bytes" => match c.next() {
                                Some(W::Str(s, _)) if !s.is_empty() => Cond::Bytes(s.clone()),
                                _ => return Err(err(line, "expected a string after `bytes`")),
                            },
                            _ => return Err(err(line, format!("unknown condition {cond:?}"))),
                        });
                        if !c.eat_p(b',') {
                            break;
                        }
                    }
                }
                if !c.eat_p(b'=') {
                    return Err(err(line, "expected `=`"));
                }
                let pat = parse_pattern(&mut c)?;
                ast.rules.push(RuleDef {
                    tier,
                    construct,
                    contexts,
                    conds,
                    pat,
                    line,
                });
            }
            "expect" => {
                let t = c.id("a tier or `none`")?;
                let tier = if t == "none" {
                    None
                } else {
                    Some(parse_tier(&t, line)?)
                };
                let construct = match c.peek() {
                    Some(W::Id(s)) => {
                        c.i += 1;
                        Some(s.clone())
                    }
                    _ => None,
                };
                let Some(W::Str(s, _)) = c.next() else {
                    return Err(err(line, "expected the sample as a string"));
                };
                if tier.is_none() && construct.is_some() {
                    return Err(err(line, "`expect none` takes no construct"));
                }
                ast.expects.push(Expect {
                    tier,
                    construct,
                    input: s.clone(),
                    line,
                });
                if !c.at_end() {
                    return Err(err(line, "trailing input"));
                }
            }
            other => return Err(err(line, format!("unknown statement {other:?}"))),
        }
    }
    if ast.name.is_empty() {
        return Err(err(0, "missing `language`"));
    }
    Ok(ast)
}
