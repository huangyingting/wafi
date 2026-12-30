//! Bounded template expression and directive structural parser.
//!
//! Analyses the normalized [`lexer::ExprTok`] stream into structural semantic
//! findings:
//! - Access/reflection chains (`.prop`, `['prop']`, `|attr('prop')`, `?builtin`)
//! - Execution sink calls & filter-callback execution (`|filter('system')`, `system(...)`, `execSync(...)`)
//! - JVM / SpEL / Freemarker / Velocity reflection chains (`getClass().forName(...)`, `T(java.lang.*)`)
//! - Handlebars S-expression lookup/constructor chains (`(lookup ...)`)
//! - Directive statements (`{% import ... %}`, `<#assign ...>`, `#set(...)`, HFS `{.exec|...}`)
//! - Constant arithmetic probes (`7*7`, `7*'7'`, `(1+2)*3`)

use super::lexer::{self, ExprTok, ExprTokKind};
use crate::Tier;
use crate::profile::contains_ci;

const MAX_DEPTH: usize = 24;

#[derive(Debug, Default)]
pub(crate) struct ExprVerdict {
    pub best_tier: Option<Tier>,
    pub construct: &'static str,
    pub over_budget: bool,
}

impl ExprVerdict {
    fn record(&mut self, tier: Tier, construct: &'static str) {
        if self.best_tier.is_none_or(|t| tier > t) {
            self.best_tier = Some(tier);
            self.construct = construct;
        }
    }
}

/// Strip leading `$` from Velocity/Smarty/PHP variable names.
fn strip_dollar(ident: &[u8]) -> &[u8] {
    ident.strip_prefix(b"$").unwrap_or(ident)
}

/// Python reflection / sandbox-escape dunder attributes.
fn is_python_dunder(name: &[u8]) -> bool {
    const DUNDERS: &[&[u8]] = &[
        b"__class__",
        b"__mro__",
        b"__base__",
        b"__bases__",
        b"__subclasses__",
        b"__globals__",
        b"__builtins__",
        b"__import__",
        b"__init__",
        b"__code__",
        b"__closure__",
        b"__reduce__",
        b"__reduce_ex__",
        b"__getattribute__",
    ];
    DUNDERS.iter().any(|d| name.eq_ignore_ascii_case(d))
}

/// Java / JVM reflection methods and class names.
fn is_jvm_reflection_step(name: &[u8]) -> bool {
    const STEPS: &[&[u8]] = &[
        b"getclass",
        b"getclassloader",
        b"loadclass",
        b"forname",
        b"getmethod",
        b"getdeclaredmethod",
        b"getconstructor",
        b"newinstance",
        b"getruntime",
        b"processbuilder",
        b"inspect",
        b"classloader",
    ];
    STEPS.iter().any(|s| name.eq_ignore_ascii_case(s))
}

/// Direct OS / code execution sink functions across Python, Ruby, PHP, JS, Java.
fn is_exec_sink_fn(name: &[u8]) -> bool {
    const SINKS: &[&[u8]] = &[
        b"system",
        b"popen",
        b"exec",
        b"execsync",
        b"shell_exec",
        b"passthru",
        b"proc_open",
        b"phpinfo",
        b"eval",
        b"call_user_func",
        b"call_user_func_array",
        b"registerundefinedfiltercallback",
        b"getfilter",
        b"subclasses",
        b"__import__",
    ];
    SINKS.iter().any(|s| name.eq_ignore_ascii_case(s))
}

/// Dangerous string literal references inside template expressions (e.g.
/// `"freemarker.template.utility.Execute"`, `"java.lang.Runtime"`, `"child_process"`).
fn is_dangerous_class_or_module_str(s: &[u8]) -> bool {
    const NEEDLES: &[&[u8]] = &[
        b"freemarker.template.utility.execute",
        b"freemarker.template.utility.objectconstructor",
        b"freemarker.template.utility.jythonruntime",
        b"java.lang.runtime",
        b"java.lang.processbuilder",
        b"child_process",
        b"os.popen",
        b"os.system",
    ];
    NEEDLES
        .iter()
        .any(|n| s.len() >= n.len() && contains_ci(s, n))
}

/// Check if `tokens` is a pure constant arithmetic probe: `Atom (Op Atom)+`,
/// where `Atom` is `Number`, quoted numeric string `'7'`, or `(` Arith `)`.
pub(crate) fn is_arithmetic_probe(tokens: &[ExprTok]) -> bool {
    if tokens.len() < 3 || tokens.len() > 24 {
        return false;
    }
    let mut pos = 0usize;
    let mut ops = 0usize;
    let ok = parse_arith(tokens, &mut pos, &mut ops, 0);
    ok && ops >= 1 && pos == tokens.len()
}

fn parse_arith(tokens: &[ExprTok], pos: &mut usize, ops: &mut usize, depth: usize) -> bool {
    if depth >= 8 || !parse_arith_atom(tokens, pos, ops, depth) {
        return false;
    }
    while *pos < tokens.len() {
        if matches!(
            tokens[*pos].kind,
            ExprTokKind::Star | ExprTokKind::Plus | ExprTokKind::Minus | ExprTokKind::Slash
        ) {
            *pos += 1;
            *ops += 1;
            if !parse_arith_atom(tokens, pos, ops, depth) {
                return false;
            }
        } else {
            break;
        }
    }
    true
}

fn parse_arith_atom(tokens: &[ExprTok], pos: &mut usize, ops: &mut usize, depth: usize) -> bool {
    let Some(tok) = tokens.get(*pos) else {
        return false;
    };
    match &tok.kind {
        ExprTokKind::Number(_) => {
            *pos += 1;
            true
        }
        ExprTokKind::String(s) if !s.is_empty() && s.iter().all(u8::is_ascii_digit) => {
            *pos += 1;
            true
        }
        ExprTokKind::LParen => {
            *pos += 1;
            if !parse_arith(tokens, pos, ops, depth + 1) {
                return false;
            }
            if tokens
                .get(*pos)
                .is_some_and(|t| t.kind == ExprTokKind::RParen)
            {
                *pos += 1;
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Structural expression parser over a normalized [`ExprTok`] stream.
pub(crate) fn analyze_expr(
    expr_bytes: &[u8],
    strong_delim: bool,
    engine: &'static str,
) -> ExprVerdict {
    let (tokens, expr_over_budget, noise_high) = lexer::lex_expr(expr_bytes);
    let mut verdict = ExprVerdict {
        over_budget: expr_over_budget && !noise_high,
        ..ExprVerdict::default()
    };
    if expr_over_budget && strong_delim {
        if !noise_high {
            verdict.record(Tier::Medium, "template.over_budget");
        }
        // Always inspect the trailing window of an over-budget strong-delimiter expression
        // (even when the head was noisy) so padding like `{{1%1%...config.__class__...}}`
        // cannot hide a High gadget (#158).
        if expr_bytes.len() > 256 {
            let tail = &expr_bytes[expr_bytes.len().saturating_sub(512)..];
            let (tail_tokens, _, tail_noise) = lexer::lex_expr(tail);
            if !tail_noise && !tail_tokens.is_empty() {
                let mut tparser = ExprParser {
                    tokens: &tail_tokens,
                    pos: 0,
                    depth: 0,
                    strong_delim,
                    engine,
                    verdict: &mut verdict,
                };
                tparser.parse_all();
            }
        }
    }
    if tokens.is_empty() {
        return verdict;
    }

    // 1. Constant arithmetic probe (`{{7*7}}`, `{{7*'7'}}`, `${3*3}`, `@(1+2)`, `#{(7+7)*7}`).
    let has_mul_or_add = tokens
        .iter()
        .any(|t| matches!(t.kind, ExprTokKind::Star | ExprTokKind::Plus));
    if (strong_delim || has_mul_or_add) && is_arithmetic_probe(&tokens) {
        verdict.record(Tier::Medium, "template.probe");
    }

    // 2. Exact Jinja2/Twig introspection probes (`{{self}}`, `{{config}}`, `{{settings}}`).
    if strong_delim
        && engine == "jinja"
        && tokens.len() == 1
        && let ExprTokKind::Ident(ref id) = tokens[0].kind
        && (id.eq_ignore_ascii_case(b"self")
            || id.eq_ignore_ascii_case(b"config")
            || id.eq_ignore_ascii_case(b"settings"))
    {
        verdict.record(Tier::Medium, "template.probe");
    }

    // 3. Parse every expression / access chain / call / filter / S-expr in the token stream.
    let mut parser = ExprParser {
        tokens: &tokens,
        pos: 0,
        depth: 0,
        strong_delim,
        engine,
        verdict: &mut verdict,
    };
    parser.parse_all();
    verdict
}

/// Parse a template directive block (`{% ... %}`, `<# ... >`, `#set(...)`, `{.exec|...}`).
pub(crate) fn analyze_directive(body: &[u8], engine: &'static str) -> ExprVerdict {
    let mut verdict = ExprVerdict::default();

    // HFS macro directives: `{.exec|... .}`, `{.add|7|7 .}`, `{.load|... .}`, `{.save|... .}`
    if engine == "hfs" {
        if let Some(bar) = body.iter().position(|&b| b == b'|') {
            let cmd = body[..bar].trim_ascii();
            if cmd.eq_ignore_ascii_case(b"exec")
                || cmd.eq_ignore_ascii_case(b"add")
                || cmd.eq_ignore_ascii_case(b"load")
                || cmd.eq_ignore_ascii_case(b"save")
                || cmd.eq_ignore_ascii_case(b"calc")
            {
                verdict.record(Tier::High, "template.directive_exec");
            }
        }
        return verdict;
    }

    let (tokens, dir_over_budget, noise_high) = lexer::lex_expr(body);
    if dir_over_budget && !noise_high {
        verdict.over_budget = true;
        verdict.record(Tier::Medium, "template.over_budget");
    }
    let Some(first) = tokens.first() else {
        return verdict;
    };

    if let ExprTokKind::Ident(ref kw) = first.kind {
        match engine {
            "freemarker" => {
                // `<#assign ex="..."?new()>`, `<#eval ...>`, `<#include ...>`
                if kw.eq_ignore_ascii_case(b"assign")
                    || kw.eq_ignore_ascii_case(b"eval")
                    || kw.eq_ignore_ascii_case(b"import")
                    || kw.eq_ignore_ascii_case(b"include")
                {
                    let inner = analyze_expr(body, true, engine);
                    if inner.best_tier == Some(Tier::High) || kw.eq_ignore_ascii_case(b"eval") {
                        verdict.record(Tier::High, "template.directive_exec");
                    }
                }
            }
            "jinja_stmt" => {
                // `{% import ... %}`, `{% from ... import ... %}`, `{% set x = ... %}`, Django `{% debug %}`
                if kw.eq_ignore_ascii_case(b"import") || kw.eq_ignore_ascii_case(b"from") {
                    verdict.record(Tier::High, "template.directive_exec");
                } else if kw.eq_ignore_ascii_case(b"debug") && tokens.len() == 1 {
                    verdict.record(Tier::Medium, "template.probe");
                }
                let inner = analyze_expr(body, true, engine);
                if let Some(t) = inner.best_tier {
                    verdict.record(t, inner.construct);
                }
            }
            "velocity" => {
                // `#set($x = ...)` — judge inner expression; if reflection/exec found, elevate to directive_exec;
                // also recognize `#set($x = 7*7)` arithmetic probes on the RHS of `=`.
                let inner = analyze_expr(body, true, engine);
                if inner.best_tier == Some(Tier::High) {
                    verdict.record(Tier::High, "template.gadget_chain");
                } else if kw.eq_ignore_ascii_case(b"evaluate") {
                    verdict.record(Tier::High, "template.directive_exec");
                } else if kw.eq_ignore_ascii_case(b"set")
                    && let Some(eq_idx) = tokens.iter().position(|t| t.kind == ExprTokKind::Assign)
                {
                    let mut rhs = &tokens[eq_idx + 1..];
                    while rhs.last().is_some_and(|t| t.kind == ExprTokKind::RParen) {
                        rhs = &rhs[..rhs.len() - 1];
                    }
                    if is_arithmetic_probe(rhs) {
                        verdict.record(Tier::Medium, "template.probe");
                    }
                }
            }
            "erb" | "razor_code" => {
                let inner = analyze_expr(body, true, engine);
                if let Some(t) = inner.best_tier {
                    verdict.record(t, inner.construct);
                }
            }
            "smarty_php" => {
                let inner = analyze_expr(body, true, engine);
                if let Some(t) = inner.best_tier {
                    verdict.record(t, inner.construct);
                } else if body.contains(&b'(') || body.contains(&b';') || body.contains(&b'$') {
                    verdict.record(Tier::High, "template.directive_exec");
                }
            }
            _ => {}
        }
    } else {
        let inner = analyze_expr(body, true, engine);
        if let Some(t) = inner.best_tier {
            verdict.record(t, inner.construct);
        }
    }

    verdict
}

struct ExprParser<'a> {
    tokens: &'a [ExprTok],
    pos: usize,
    depth: usize,
    strong_delim: bool,
    engine: &'static str,
    verdict: &'a mut ExprVerdict,
}

impl<'a> ExprParser<'a> {
    fn peek(&self) -> Option<&'a ExprTok> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<&'a ExprTok> {
        let t = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn parse_all(&mut self) {
        let mut steps = 0usize;
        while self.pos < self.tokens.len() && steps < 512 {
            steps += 1;
            let before = self.pos;
            self.parse_chain();
            if self.pos == before {
                self.bump();
            }
        }
        if self.pos < self.tokens.len() {
            self.verdict.over_budget = true;
            if self.strong_delim {
                self.verdict.record(Tier::Medium, "template.over_budget");
            }
        }
    }

    /// Parse a postfix access/call/filter/builtin chain:
    /// `primary ( '.' ident | '[' expr ']' | '(' args ')' | '|' filter ['(' args ')'] | '?' builtin ['(' args ')'] )*`
    fn parse_chain(&mut self) {
        let Some(first) = self.peek() else {
            return;
        };

        // Check Handlebars S-expression `(lookup ...)` or `(with ...)`.
        if first.kind == ExprTokKind::LParen {
            if let Some(ExprTok {
                kind: ExprTokKind::Ident(id),
            }) = self.tokens.get(self.pos + 1)
                && id.eq_ignore_ascii_case(b"lookup")
            {
                self.verdict.record(Tier::High, "template.gadget_chain");
            }
            if self.depth >= MAX_DEPTH {
                // Flatten excess parenthesis nesting rather than discarding the inner gadget.
                self.verdict.over_budget = true;
                if self.strong_delim {
                    self.verdict.record(Tier::Medium, "template.over_budget");
                }
                self.bump();
                return;
            }
            self.depth += 1;
            self.bump();
            let mut n = 0;
            while self.pos < self.tokens.len()
                && self.peek().is_some_and(|t| t.kind != ExprTokKind::RParen)
                && n < 64
            {
                n += 1;
                let before = self.pos;
                self.parse_chain();
                if self.pos == before {
                    self.bump();
                }
            }
            if self.peek().is_some_and(|t| t.kind == ExprTokKind::RParen) {
                self.bump();
            }
            self.depth -= 1;
            // Allow trailing postfix calls after `( ... )` such as `(range.constructor(...))()`.
            self.parse_postfix_from(ChainState::default());
            return;
        }

        // Check SpEL `T(java.lang.Runtime)` type expression (strictly bounded).
        if let ExprTokKind::Ident(ref id) = first.kind
            && id.as_slice() == b"T"
            && self
                .tokens
                .get(self.pos + 1)
                .is_some_and(|t| t.kind == ExprTokKind::LParen)
        {
            let mut q = self.pos + 2;
            let max_q = (self.pos + 2 + 16).min(self.tokens.len());
            let mut type_name = Vec::new();
            while q < max_q && self.tokens[q].kind != ExprTokKind::RParen && type_name.len() < 128
            {
                match &self.tokens[q].kind {
                    ExprTokKind::Ident(part) => type_name.extend_from_slice(part),
                    ExprTokKind::Dot => type_name.push(b'.'),
                    _ => break,
                }
                q += 1;
            }
            if type_name.len() >= 10 && type_name[..10].eq_ignore_ascii_case(b"java.lang.") {
                self.verdict.record(Tier::High, "template.gadget_chain");
            }
        }

        let mut state = ChainState::default();
        match &first.kind {
            ExprTokKind::Ident(id) => {
                let norm = strip_dollar(id);
                state.push_root(norm, self.strong_delim, self.engine, self.verdict);
                self.bump();
            }
            ExprTokKind::String(s) => {
                if is_dangerous_class_or_module_str(s) {
                    self.verdict.record(Tier::High, "template.gadget_chain");
                }
                if is_python_dunder(s) {
                    self.verdict.record(Tier::High, "template.gadget_chain");
                }
                state.last_str = Some(s.clone());
                self.bump();
            }
            ExprTokKind::LBracket => {
                if self.depth >= MAX_DEPTH {
                    self.verdict.over_budget = true;
                    if self.strong_delim {
                        self.verdict.record(Tier::Medium, "template.over_budget");
                    }
                    self.bump();
                    return;
                }
                self.depth += 1;
                self.bump();
                let mut n = 0;
                while self.pos < self.tokens.len()
                    && self.peek().is_some_and(|t| t.kind != ExprTokKind::RBracket)
                    && n < 64
                {
                    n += 1;
                    let before = self.pos;
                    self.parse_chain();
                    if self.pos == before {
                        self.bump();
                    }
                }
                if self.peek().is_some_and(|t| t.kind == ExprTokKind::RBracket) {
                    self.bump();
                }
                self.depth -= 1;
            }
            _ => {
                self.bump();
                return;
            }
        }

        self.parse_postfix_from(state);
    }

    fn parse_postfix_from(&mut self, mut state: ChainState) {
        let mut steps = 0usize;
        while steps < 64 {
            let Some(tok) = self.peek() else {
                break;
            };
            match &tok.kind {
                ExprTokKind::Dot => {
                    self.bump();
                    if let Some(ExprTok {
                        kind: ExprTokKind::Ident(prop),
                    }) = self.peek()
                    {
                        let p = strip_dollar(prop).to_vec();
                        self.bump();
                        state.push_member(&p, self.strong_delim, self.engine, self.verdict);
                    } else {
                        break;
                    }
                }
                ExprTokKind::Colon
                    if self
                        .tokens
                        .get(self.pos + 1)
                        .is_some_and(|t| t.kind == ExprTokKind::Colon) =>
                {
                    // PHP / Smarty static method access `Class::method(...)`.
                    self.bump();
                    self.bump();
                    if let Some(ExprTok {
                        kind: ExprTokKind::Ident(prop),
                    }) = self.peek()
                    {
                        let p = strip_dollar(prop).to_vec();
                        self.bump();
                        state.push_member(&p, self.strong_delim, self.engine, self.verdict);
                    } else {
                        break;
                    }
                }
                ExprTokKind::LBracket => {
                    self.bump();
                    // Check for resolved string key `['__class__']` (already concat-folded by lexer!).
                    if let Some(ExprTok {
                        kind: ExprTokKind::String(key),
                    }) = self.peek()
                    {
                        let k = key.clone();
                        self.bump();
                        state.push_member(&k, self.strong_delim, self.engine, self.verdict);
                        if self.peek().is_some_and(|t| t.kind == ExprTokKind::RBracket) {
                            self.bump();
                        }
                    } else if self.depth >= MAX_DEPTH {
                        self.verdict.over_budget = true;
                        if self.strong_delim {
                            self.verdict.record(Tier::Medium, "template.over_budget");
                        }
                    } else {
                        self.depth += 1;
                        let mut n = 0;
                        while self.pos < self.tokens.len()
                            && self.peek().is_some_and(|t| t.kind != ExprTokKind::RBracket)
                            && n < 32
                        {
                            n += 1;
                            let before = self.pos;
                            self.parse_chain();
                            if self.pos == before {
                                self.bump();
                            }
                        }
                        if self.peek().is_some_and(|t| t.kind == ExprTokKind::RBracket) {
                            self.bump();
                        }
                        self.depth -= 1;
                    }
                }
                ExprTokKind::LParen => {
                    let first_str_arg = self.parse_call_args_and_get_first_string();
                    state.record_call(first_str_arg.as_deref(), self.strong_delim, self.verdict);
                }
                ExprTokKind::Pipe => {
                    // Jinja2 / Twig filter: `|attr('__class__')`, `|filter('system')`, `|map(...)`
                    self.bump();
                    if let Some(ExprTok {
                        kind: ExprTokKind::Ident(flt),
                    }) = self.peek()
                    {
                        let fname = flt.clone();
                        self.bump();
                        let first_arg =
                            if self.peek().is_some_and(|t| t.kind == ExprTokKind::LParen) {
                                self.parse_call_args_and_get_first_string()
                            } else {
                                None
                            };
                        state.record_filter(
                            &fname,
                            first_arg.as_deref(),
                            self.strong_delim,
                            self.engine,
                            self.verdict,
                        );
                    } else {
                        break;
                    }
                }
                ExprTokKind::Question => {
                    // Freemarker built-in: `?new()`, `?api`
                    self.bump();
                    if let Some(ExprTok {
                        kind: ExprTokKind::Ident(bi),
                    }) = self.peek()
                    {
                        let bname = bi.clone();
                        self.bump();
                        let has_call = if self.peek().is_some_and(|t| t.kind == ExprTokKind::LParen)
                        {
                            self.parse_call_args_and_get_first_string();
                            true
                        } else {
                            false
                        };
                        if (bname.eq_ignore_ascii_case(b"new") && has_call)
                            || bname.eq_ignore_ascii_case(b"api")
                        {
                            self.verdict.record(Tier::High, "template.gadget_chain");
                        }
                    } else {
                        break;
                    }
                }
                _ => break,
            }
            steps += 1;
        }
    }

    fn parse_call_args_and_get_first_string(&mut self) -> Option<Vec<u8>> {
        self.bump(); // '('
        let first_str = if let Some(ExprTok {
            kind: ExprTokKind::String(s),
        }) = self.peek()
        {
            Some(s.clone())
        } else {
            None
        };
        if self.depth >= MAX_DEPTH {
            self.verdict.over_budget = true;
            if self.strong_delim {
                self.verdict.record(Tier::Medium, "template.over_budget");
            }
            return first_str;
        }
        self.depth += 1;
        let mut n = 0;
        while self.pos < self.tokens.len()
            && self.peek().is_some_and(|t| t.kind != ExprTokKind::RParen)
            && n < 64
        {
            n += 1;
            let before = self.pos;
            self.parse_chain();
            if self.pos == before {
                self.bump();
            }
        }
        if self.peek().is_some_and(|t| t.kind == ExprTokKind::RParen) {
            self.bump();
        }
        self.depth -= 1;
        first_str
    }
}

#[derive(Default)]
struct ChainState {
    root: Vec<u8>,
    prev: Vec<u8>,
    last: Vec<u8>,
    last_str: Option<Vec<u8>>,
    jvm_steps: usize,
    saw_constructor: bool,
    saw_self_env: bool,
    saw_io_or_os: bool,
}

impl ChainState {
    fn push_root(
        &mut self,
        ident: &[u8],
        strong_delim: bool,
        engine: &'static str,
        verdict: &mut ExprVerdict,
    ) {
        self.root = ident.to_vec();
        self.last = ident.to_vec();
        if is_python_dunder(ident) {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        if ident.eq_ignore_ascii_case(b"subprocess") {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        if ident.eq_ignore_ascii_case(b"os")
            || ident.eq_ignore_ascii_case(b"io")
            || ident.eq_ignore_ascii_case(b"open3")
            || ident.eq_ignore_ascii_case(b"kernel")
            || ident.eq_ignore_ascii_case(b"file")
        {
            self.saw_io_or_os = true;
        }
        if strong_delim
            && (ident.eq_ignore_ascii_case(b"lipsum") || ident.eq_ignore_ascii_case(b"cycler"))
        {
            verdict.record(Tier::Medium, "template.gadget_chain");
        }
        if engine == "smarty" && ident.eq_ignore_ascii_case(b"smarty") {
            // `{$smarty.version}` handled when `.version` is pushed.
        }
    }

    fn push_member(
        &mut self,
        prop: &[u8],
        strong_delim: bool,
        engine: &'static str,
        verdict: &mut ExprVerdict,
    ) {
        self.prev = std::mem::take(&mut self.last);
        self.last = prop.to_vec();

        if is_python_dunder(prop) {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        if is_jvm_reflection_step(prop) {
            self.jvm_steps += 1;
            if self.jvm_steps >= 2
                || prop.eq_ignore_ascii_case(b"getruntime")
                || prop.eq_ignore_ascii_case(b"getclassloader")
                || prop.eq_ignore_ascii_case(b"loadclass")
                || prop.eq_ignore_ascii_case(b"processbuilder")
                || (self.root.eq_ignore_ascii_case(b"class")
                    && prop.eq_ignore_ascii_case(b"inspect"))
            {
                verdict.record(Tier::High, "template.gadget_chain");
            }
        }
        if prop.eq_ignore_ascii_case(b"constructor") {
            self.saw_constructor = true;
            if self.root.eq_ignore_ascii_case(b"range") {
                verdict.record(Tier::High, "template.gadget_chain");
            }
        }
        if prop.eq_ignore_ascii_case(b"mainmodule") || prop.eq_ignore_ascii_case(b"child_process") {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        // ASP.NET Razor `System.Diagnostics.Process` / `ProcessStartInfo`
        if (self.prev.eq_ignore_ascii_case(b"diagnostics") && prop.eq_ignore_ascii_case(b"process"))
            || prop.eq_ignore_ascii_case(b"processstartinfo")
        {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        // Smarty `Smarty_Internal_Write_File::writeFile(...)`
        if self.root.len() >= 15
            && self.root[..15].eq_ignore_ascii_case(b"smarty_internal")
            && (prop.eq_ignore_ascii_case(b"writefile")
                || prop.eq_ignore_ascii_case(b"getstreamvariable"))
        {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        // Twig `_self.env` / Symfony `app.request.*` / Flask `request.application`
        if self.prev.eq_ignore_ascii_case(b"_self") && prop.eq_ignore_ascii_case(b"env") {
            self.saw_self_env = true;
            verdict.record(Tier::High, "template.gadget_chain");
        }
        if self.prev.eq_ignore_ascii_case(b"request") && prop.eq_ignore_ascii_case(b"application") {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        if self.prev.eq_ignore_ascii_case(b"app") && prop.eq_ignore_ascii_case(b"request") {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        // Django/Flask secret-key extraction (`request.user.groups...SECRET_KEY`, `signer.key`).
        if prop.eq_ignore_ascii_case(b"secret_key")
            || (self.prev.eq_ignore_ascii_case(b"signer") && prop.eq_ignore_ascii_case(b"key"))
        {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        // `.class.base` / `.class.mro`
        if self.prev.eq_ignore_ascii_case(b"class")
            && (prop.eq_ignore_ascii_case(b"base") || prop.eq_ignore_ascii_case(b"mro"))
        {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        // `os.popen` / `os.system` / `IO.popen` / `Open3.capture2` / `Kernel.open` / `File.read`
        if self.saw_io_or_os
            && (prop.eq_ignore_ascii_case(b"popen")
                || prop.eq_ignore_ascii_case(b"system")
                || prop.eq_ignore_ascii_case(b"open")
                || prop.eq_ignore_ascii_case(b"read")
                || prop.eq_ignore_ascii_case(b"capture2")
                || prop.eq_ignore_ascii_case(b"capture3"))
        {
            verdict.record(Tier::High, "template.gadget_chain");
        }
        // Smarty `{$smarty.version}` probe
        if engine == "smarty" && self.root.eq_ignore_ascii_case(b"smarty") {
            verdict.record(Tier::Medium, "template.probe");
        }
        // Jinja `self._TemplateReference`
        if strong_delim
            && self.prev.eq_ignore_ascii_case(b"self")
            && prop.eq_ignore_ascii_case(b"_templatereference")
        {
            verdict.record(Tier::Medium, "template.gadget_chain");
        }
    }

    fn record_call(
        &mut self,
        first_str_arg: Option<&[u8]>,
        strong_delim: bool,
        verdict: &mut ExprVerdict,
    ) {
        let name = self.last.as_slice();
        if is_exec_sink_fn(name)
            || (self.jvm_steps >= 1
                && (is_jvm_reflection_step(name)
                    || name.eq_ignore_ascii_case(b"invoke")
                    || name.eq_ignore_ascii_case(b"start")))
        {
            verdict.record(Tier::High, "template.gadget_chain");
            return;
        }
        if name.eq_ignore_ascii_case(b"getclass") {
            verdict.record(Tier::High, "template.gadget_chain");
            return;
        }
        if name.eq_ignore_ascii_case(b"items") || name.eq_ignore_ascii_case(b"iteritems") {
            if self.prev.eq_ignore_ascii_case(b"config") {
                verdict.record(Tier::High, "template.gadget_chain");
            }
            return;
        }
        if self.saw_constructor && first_str_arg.is_some() {
            verdict.record(Tier::High, "template.gadget_chain");
            return;
        }
        if name.eq_ignore_ascii_case(b"require")
            && first_str_arg.is_some_and(|s| s.eq_ignore_ascii_case(b"child_process"))
        {
            verdict.record(Tier::High, "template.gadget_chain");
            return;
        }
        if strong_delim
            && (name.eq_ignore_ascii_case(b"dump")
                || name.eq_ignore_ascii_case(b"touppercase")
                || name.eq_ignore_ascii_case(b"tolowercase"))
        {
            verdict.record(Tier::Medium, "template.gadget_chain");
        }
    }

    fn record_filter(
        &mut self,
        filter_name: &[u8],
        first_str_arg: Option<&[u8]>,
        strong_delim: bool,
        engine: &'static str,
        verdict: &mut ExprVerdict,
    ) {
        // Direct execution sink filter (`{{"id" | system}}`, `{{'id' | passthru}}`).
        if is_exec_sink_fn(filter_name) {
            verdict.record(Tier::High, "template.gadget_chain");
            return;
        }
        // `|attr('__class__')` resolves directly into a member access step!
        if filter_name.eq_ignore_ascii_case(b"attr") {
            if let Some(arg) = first_str_arg {
                self.push_member(arg, strong_delim, engine, verdict);
            } else if strong_delim {
                verdict.record(Tier::Medium, "template.gadget_chain");
            }
            return;
        }
        // Twig `|filter('system')`, `|map('system')`, `|reduce(...)`
        if filter_name.eq_ignore_ascii_case(b"filter")
            || filter_name.eq_ignore_ascii_case(b"map")
            || filter_name.eq_ignore_ascii_case(b"reduce")
        {
            if let Some(arg) = first_str_arg
                && is_exec_sink_fn(arg)
            {
                verdict.record(Tier::High, "template.gadget_chain");
            } else if strong_delim {
                verdict.record(Tier::Medium, "template.gadget_chain");
            }
        }
    }
}
