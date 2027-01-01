//! The expression and statement parser, and the sinks it finds.

use super::lexer::{TokKind, Token, decode_js_ident, decode_js_string, has_js_line_terminator};
use super::{JsAnalysis, MAX_DEPTH};

fn is_js_exec_sink_ident(ident: &[u8]) -> bool {
    const SINKS: &[&[u8]] = &[
        b"alert",
        b"confirm",
        b"prompt",
        b"eval",
        b"Function",
        b"setTimeout",
        b"setInterval",
        b"execScript",
        b"import",
        b"fetch",
        b"open",
        b"atob",
        b"btoa",
        b"print",
        b"fromCharCode",
        b"write",
        b"writeln",
        b"createElement",
        b"appendChild",
        b"insertAdjacentHTML",
        b"replace",
        b"assign",
        b"apply",
        b"call",
        b"constructor",
        b"exec",
        b"sendBeacon",
        b"postMessage",
        b"XMLHttpRequest",
    ];
    SINKS.iter().any(|s| ident.eq_ignore_ascii_case(s))
}

fn is_dom_assign_sink(ident: &[u8]) -> bool {
    const SINKS: &[&[u8]] = &[
        b"location",
        b"href",
        b"cookie",
        b"domain",
        b"innerHTML",
        b"outerHTML",
        b"srcdoc",
        b"src",
        b"action",
        b"onerror",
        b"onload",
        b"onclick",
        b"onfocus",
        b"onmouseover",
        b"onhashchange",
    ];
    SINKS.iter().any(|s| ident.eq_ignore_ascii_case(s))
}

fn is_mongo_method(ident: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"insert",
        b"insertOne",
        b"insertMany",
        b"find",
        b"findOne",
        b"update",
        b"updateOne",
        b"updateMany",
        b"remove",
        b"deleteOne",
        b"deleteMany",
        b"drop",
        b"mapReduce",
        b"aggregate",
        b"eval",
        b"runCommand",
        b"adminCommand",
        b"getCollectionNames",
        b"getCollection",
        b"getSiblingDB",
        b"createUser",
        b"auth",
    ];
    METHODS.iter().any(|m| ident.eq_ignore_ascii_case(m))
}

fn is_js_keyword_non_callee(ident: &[u8]) -> bool {
    matches!(
        ident,
        b"if"
            | b"for"
            | b"while"
            | b"switch"
            | b"catch"
            | b"with"
            | b"function"
            | b"return"
            | b"throw"
            | b"typeof"
            | b"void"
            | b"delete"
            | b"else"
            | b"do"
            | b"try"
            | b"finally"
            | b"var"
            | b"let"
            | b"const"
            | b"class"
            | b"case"
            | b"in"
            | b"of"
            | b"instanceof"
    )
}

/// Bounded recursive-descent JS statement/expression analyser.
pub(super) struct JsParser<'a> {
    src: &'a [u8],
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
    strict_breakout: bool,
    out: JsAnalysis,
    saw_syntax_error: bool,
    saw_throw: bool,
}

impl<'a> JsParser<'a> {
    pub(super) fn new(src: &'a [u8], tokens: &'a [Token], strict_breakout: bool) -> Self {
        Self {
            src,
            tokens,
            pos: 0,
            depth: 0,
            strict_breakout,
            out: JsAnalysis {
                valid_syntax: true,
                ..JsAnalysis::default()
            },
            saw_syntax_error: false,
            saw_throw: false,
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_kind(&self) -> Option<TokKind> {
        self.tokens.get(self.pos).map(|t| t.kind)
    }

    fn text(&self, tok: &Token) -> &'a [u8] {
        &self.src[tok.span.clone()]
    }

    fn bump(&mut self) -> Option<&Token> {
        let t = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    pub(super) fn run(mut self) -> JsAnalysis {
        // In strict breakout mode, any `Invalid` token anywhere in the active
        // breakout prefix invalidates syntax immediately (eliminates random
        // high-entropy ciphertext like Akamai `sensor_data`).
        // Allow an unterminated string ONLY if it is the very last token of a
        // multi-statement breakout (e.g. `";return(true);var xyz='a` balancing
        // a trailing host quote with a different quote char).
        if self.strict_breakout {
            let last_idx = self.tokens.len().saturating_sub(1);
            let bad = self.tokens.iter().enumerate().any(|(idx, t)| {
                t.kind == TokKind::Invalid
                    || (t.unterminated
                        && !(idx == last_idx && idx >= 2 && t.kind == TokKind::String))
            });
            if bad {
                self.out.valid_syntax = false;
                return self.out;
            }
        }

        // Skip leading statement separators (`;`, `,`, `)`, `}`, `]`) left over from host context.
        while matches!(
            self.peek_kind(),
            Some(
                TokKind::Semicolon
                    | TokKind::Comma
                    | TokKind::RParen
                    | TokKind::RBrace
                    | TokKind::RBracket
            )
        ) {
            self.bump();
        }

        let mut stmts = 0usize;
        while self.pos < self.tokens.len() && stmts < 128 {
            stmts += 1;
            let before = self.pos;
            self.parse_stmt();
            // Consume optional statement terminators (and in breakout mode, host
            // closing delimiters `)` / `]` / `}` closing the enclosing host call,
            // array, or object literal, e.g. `",1,alert(1))//` or `",1];alert(1)//`).
            let mut consumed_host_closer = false;
            loop {
                match self.peek_kind() {
                    Some(TokKind::Semicolon) => {
                        self.bump();
                    }
                    Some(TokKind::RParen | TokKind::RBrace | TokKind::RBracket)
                        if self.strict_breakout =>
                    {
                        consumed_host_closer = true;
                        self.bump();
                    }
                    Some(TokKind::Comma) if self.strict_breakout && consumed_host_closer => {
                        self.bump();
                    }
                    _ => break,
                }
            }
            if self.pos == before {
                self.saw_syntax_error = true;
                self.bump();
            }
            // In strict breakout mode, once we have parsed a clean executable
            // statement followed by `;` or EOF (or error), check syntax cleanly.
            if self.strict_breakout && self.saw_syntax_error {
                break;
            }
        }
        if self.pos < self.tokens.len() && !(self.strict_breakout && self.saw_syntax_error) {
            self.out.over_budget = true;
        }

        if self.saw_throw && self.out.has_sink_assign {
            self.out.has_throw_handler = true;
        }
        self.out.valid_syntax = !self.saw_syntax_error;
        self.out
    }

    fn parse_stmt(&mut self) {
        if self.depth >= MAX_DEPTH {
            self.out.over_budget = true;
            return;
        }
        let Some(tok) = self.peek().cloned() else {
            return;
        };
        if tok.kind == TokKind::Invalid {
            self.saw_syntax_error = true;
            self.bump();
            return;
        }
        if tok.kind == TokKind::LBrace {
            self.depth += 1;
            self.bump();
            let mut n = 0;
            while self.pos < self.tokens.len()
                && self.peek_kind() != Some(TokKind::RBrace)
                && n < 64
            {
                n += 1;
                let before = self.pos;
                self.parse_stmt();
                while self.peek_kind() == Some(TokKind::Semicolon) {
                    self.bump();
                }
                if self.pos == before {
                    self.saw_syntax_error = true;
                    self.bump();
                }
            }
            if self.peek_kind() == Some(TokKind::RBrace) {
                self.bump();
            } else {
                if n >= 64 && self.pos < self.tokens.len() {
                    self.out.over_budget = true;
                }
                self.saw_syntax_error = true;
            }
            self.depth -= 1;
            return;
        }
        if tok.kind == TokKind::Ident {
            // Labeled statement (`a: alert(1)`).
            if self
                .tokens
                .get(self.pos + 1)
                .is_some_and(|t| t.kind == TokKind::Colon)
            {
                self.bump();
                self.bump();
                self.parse_stmt();
                return;
            }
            let ident = decode_js_ident(self.text(&tok));
            if ident.as_ref() == b"return" {
                self.bump();
                if let Some(next) = self.peek().cloned() {
                    let next_text = self.text(&next);
                    if (next.kind == TokKind::Ident && next_text == b"true")
                        || (next.kind == TokKind::Number && next_text != b"0")
                        || next.kind == TokKind::String
                        || next.kind == TokKind::LParen
                    {
                        self.out.has_return_truthy = true;
                    }
                    if !matches!(next.kind, TokKind::Semicolon | TokKind::RBrace) {
                        self.parse_expr_list();
                    }
                }
                return;
            }
            if ident.as_ref() == b"throw" {
                self.saw_throw = true;
                self.bump();
                self.parse_expr_list();
                return;
            }
            if matches!(ident.as_ref(), b"var" | b"let" | b"const") {
                self.bump();
                self.parse_expr_list();
                return;
            }
            if matches!(ident.as_ref(), b"if" | b"while" | b"with" | b"switch") {
                self.bump();
                if self.peek_kind() == Some(TokKind::LParen) {
                    self.parse_paren_group();
                }
                self.parse_stmt();
                return;
            }
            if ident.as_ref() == b"for" {
                self.bump();
                if self.peek_kind() == Some(TokKind::LParen) {
                    self.parse_paren_group();
                }
                self.parse_stmt();
                return;
            }
            if ident.as_ref() == b"try" {
                self.bump();
                self.parse_stmt();
                return;
            }
            if ident.as_ref() == b"catch" {
                self.bump();
                if self.peek_kind() == Some(TokKind::LParen) {
                    self.parse_paren_group();
                }
                self.parse_stmt();
                return;
            }
            if ident.as_ref() == b"else" || ident.as_ref() == b"finally" {
                self.bump();
                self.parse_stmt();
                return;
            }
        }
        self.parse_expr_list();
    }

    fn parse_expr_list(&mut self) {
        self.parse_expr();
        while self.peek_kind() == Some(TokKind::Comma) {
            self.bump();
            self.parse_expr();
        }
    }

    fn parse_expr(&mut self) {
        if self.depth >= MAX_DEPTH {
            self.out.over_budget = true;
            return;
        }
        self.depth += 1;
        let lhs = self.parse_unary_or_postfix();

        // Assignment (`lhs = rhs`, `lhs += rhs`)
        if self.peek_kind() == Some(TokKind::Assign) {
            self.bump();
            if lhs.is_sink_target {
                self.out.has_sink_assign = true;
            }
            self.parse_expr();
            self.depth -= 1;
            return;
        }

        // Binary / logical / comparison operators (flat loop, no stack growth).
        let mut ops = 0usize;
        while ops < 64 {
            let Some(op) = self.peek_kind() else {
                break;
            };
            let is_bin = matches!(
                op,
                TokKind::LogAnd
                    | TokKind::LogOr
                    | TokKind::Eq
                    | TokKind::Rel
                    | TokKind::Plus
                    | TokKind::Minus
                    | TokKind::Star
                    | TokKind::Slash
                    | TokKind::Percent
                    | TokKind::BitOp
                    | TokKind::Question
                    | TokKind::Arrow
            );
            if !is_bin {
                // Check `in` / `instanceof` keyword binary operators.
                if op == TokKind::Ident {
                    let t = self.text(&self.tokens[self.pos]);
                    if t == b"in" || t == b"instanceof" {
                        self.bump();
                        self.parse_unary_or_postfix();
                        ops += 1;
                        continue;
                    }
                }
                break;
            }
            ops += 1;
            self.bump();

            if op == TokKind::Question {
                self.parse_expr();
                if self.peek_kind() == Some(TokKind::Colon) {
                    self.bump();
                    self.parse_expr();
                }
                continue;
            }
            if op == TokKind::Arrow {
                if self.peek_kind() == Some(TokKind::LBrace) {
                    self.parse_stmt();
                } else {
                    self.parse_expr();
                }
                continue;
            }

            let rhs = self.parse_unary_or_postfix();

            // Check logical tautology for NoSQL `$where` (`' || '1'=='1`, `' || 1==1`, `' || true`).
            if matches!(op, TokKind::LogOr | TokKind::LogAnd) {
                if rhs.is_const_truthy {
                    self.out.has_logical_tautology = true;
                } else if self.peek_kind() == Some(TokKind::Eq) {
                    let cmp_tok = self.tokens[self.pos].clone();
                    let cmp_text = self.text(&cmp_tok);
                    let is_eq = cmp_text.starts_with(b"==");
                    self.bump();
                    let rhs2 = self.parse_unary_or_postfix();
                    if is_eq
                        && ((rhs.const_val.is_some() && rhs.const_val == rhs2.const_val)
                            || (rhs.is_this_chain && rhs2.is_this_chain))
                    {
                        self.out.has_logical_tautology = true;
                    }
                }
            } else if op == TokKind::Eq && lhs.const_val.is_some() && lhs.const_val == rhs.const_val
            {
                let cmp_text = self.text(&self.tokens[self.pos.saturating_sub(1)]);
                if cmp_text.starts_with(b"==") {
                    self.out.has_logical_tautology = true;
                }
            }
        }
        if ops >= 64 && self.pos < self.tokens.len() {
            self.out.over_budget = true;
        }

        // Strict breakout check: two adjacent primary tokens with no operator/separator
        // between them (e.g. `foo bar` on the same line, or stray closing tokens) is not valid JS.
        if self.strict_breakout
            && matches!(
                self.peek_kind(),
                Some(TokKind::Ident | TokKind::Number | TokKind::String | TokKind::Invalid)
            )
        {
            // Allow ASI only if a LineTerminator (`\n`, `\r`, U+2028, U+2029) separated the tokens.
            let prev_end = self
                .pos
                .checked_sub(1)
                .map(|p| self.tokens[p].span.end)
                .unwrap_or(0);
            let next_start = self.tokens[self.pos].span.start;
            let between = &self.src[prev_end..next_start];
            if !has_js_line_terminator(between) {
                self.saw_syntax_error = true;
            }
        }

        self.depth -= 1;
    }

    fn parse_unary_or_postfix(&mut self) -> ExprInfo {
        let mut is_new = false;
        // Unary prefix operators (`!`, `+`, `-`, `++`, `--`, `~`, `...`, `typeof`, `void`, `delete`, `new`, `await`).
        let mut prefixes = 0;
        while prefixes < 8 {
            let Some(tok) = self.peek().cloned() else {
                break;
            };
            if matches!(
                tok.kind,
                TokKind::Bang
                    | TokKind::Plus
                    | TokKind::Minus
                    | TokKind::IncDec
                    | TokKind::BitOp
                    | TokKind::Spread
            ) {
                self.bump();
                prefixes += 1;
                continue;
            }
            if tok.kind == TokKind::Ident {
                let ident = decode_js_ident(self.text(&tok));
                if ident.as_ref() == b"new" {
                    is_new = true;
                    self.bump();
                    prefixes += 1;
                    continue;
                }
                if matches!(ident.as_ref(), b"typeof" | b"void" | b"delete" | b"await") {
                    self.bump();
                    prefixes += 1;
                    continue;
                }
            }
            break;
        }
        if prefixes >= 8 && self.pos < self.tokens.len() {
            self.out.over_budget = true;
        }

        let mut info = self.parse_primary();
        if is_new && info.last_ident.is_some() {
            // `new Function(...)` or `new Image()` handled when `(` follows below;
            // even `new Foo` without parens is a valid constructor call in JS.
            if let Some(ref name) = info.last_ident
                && is_js_exec_sink_ident(name)
            {
                self.out.has_call = true;
                self.out.has_high_call = true;
            }
        }

        // Postfix chain: `.prop`, `?.prop`, `?.(args)`, `?.[expr]`, `[expr]`, `(args)`, `` `template` ``, `++`/`--`
        let mut steps = 0usize;
        while steps < 64 {
            let Some(kind) = self.peek_kind() else {
                break;
            };
            match kind {
                TokKind::Dot => {
                    self.bump();
                    if let Some(prop_tok) = self.peek().cloned()
                        && prop_tok.kind == TokKind::Ident
                    {
                        let prop = decode_js_ident(self.text(&prop_tok)).into_owned();
                        self.bump();
                        info.push_member(prop, false);
                        if info.is_this_chain {
                            self.out.has_this_access = true;
                        }
                    } else {
                        self.saw_syntax_error = true;
                        break;
                    }
                }
                TokKind::OptChain => {
                    self.bump();
                    match self.peek_kind() {
                        Some(TokKind::Ident) => {
                            let prop_tok = self.peek().cloned().unwrap();
                            let prop = decode_js_ident(self.text(&prop_tok)).into_owned();
                            self.bump();
                            info.push_member(prop, false);
                            if info.is_this_chain {
                                self.out.has_this_access = true;
                            }
                        }
                        // ES2020 optional call `alert?.(1)` and optional index `window?.['alert']`.
                        Some(TokKind::LParen | TokKind::LBracket) => {}
                        _ => {
                            self.saw_syntax_error = true;
                            break;
                        }
                    }
                }
                TokKind::LBracket => {
                    self.bump();
                    let folded = self.parse_computed_member_key();
                    if self.peek_kind() == Some(TokKind::RBracket) {
                        self.bump();
                    } else {
                        self.saw_syntax_error = true;
                    }
                    if let Some(key) = folded {
                        info.push_member(key, true);
                    } else {
                        info.had_computed_member = true;
                        info.is_sink_target = false;
                    }
                    if info.is_this_chain {
                        self.out.has_this_access = true;
                    }
                }
                TokKind::LParen => {
                    let arg_ok = self.parse_paren_group();
                    if !arg_ok {
                        self.saw_syntax_error = true;
                    }
                    if info.is_callable {
                        self.out.has_call = true;
                        if info.is_high_callee(is_new) {
                            self.out.has_high_call = true;
                        }
                        if info.is_mongo_db_method_call() {
                            self.out.has_mongo_db_call = true;
                        }
                        if info.is_bare_sleep_call() {
                            self.out.has_mongo_sleep = true;
                        }
                        if info.is_redis_call() {
                            self.out.has_redis_call = true;
                        }
                    }
                    // Result of a call can itself be called (`Function('...')()`).
                    info.is_callable = true;
                    info.is_iife_or_chain_call = true;
                    info.is_sink_target = false;
                    info.const_val = None;
                    info.is_const_truthy = false;
                }
                TokKind::TemplateNoSub | TokKind::TemplateHead => {
                    self.parse_template_literal();
                    if info.is_callable {
                        self.out.has_call = true;
                        if info.is_high_callee(is_new) {
                            self.out.has_high_call = true;
                        }
                    }
                    info.is_callable = true;
                    info.is_sink_target = false;
                }
                TokKind::IncDec => {
                    // Postfix `a++` / `a--`.
                    self.bump();
                    info.is_callable = false;
                    info.is_sink_target = false;
                }
                _ => break,
            }
            steps += 1;
        }
        if steps >= 64 && self.pos < self.tokens.len() {
            self.out.over_budget = true;
        }

        info
    }

    /// Parse `[ ... ]`, returning the folded constant string if the key is a
    /// string literal, `'a' + 'b'` concatenation, `String.fromCharCode(...)`, or `atob(...)`.
    fn parse_computed_member_key(&mut self) -> Option<Vec<u8>> {
        let start = self.pos;
        if let Some(folded) = self.try_fold_const_string()
            && self.peek_kind() == Some(TokKind::RBracket)
        {
            return Some(folded);
        }
        // Fallback: rewind and parse general expression inside `[ ... ]`.
        self.pos = start;
        if self.peek_kind() != Some(TokKind::RBracket) {
            self.parse_expr_list();
        }
        None
    }

    /// Try to fold a bounded constant JS string expression:
    /// - string literals (`'a' + 'b' + 'c'`)
    /// - `String.fromCharCode(97, 108, ...)` / `fromCharCode(0x61, ...)`
    /// - `atob("YWxlcnQ=")` / `window.atob("...")`
    fn try_fold_const_string(&mut self) -> Option<Vec<u8>> {
        const MAX_FOLDED: usize = 256;
        let start = self.pos;
        let mut out = self.try_fold_const_string_atom(MAX_FOLDED)?;
        let mut parts = 1usize;
        while self.peek_kind() == Some(TokKind::Plus) && parts < 16 {
            let plus_pos = self.pos;
            self.bump();
            if let Some(next_part) = self.try_fold_const_string_atom(MAX_FOLDED - out.len()) {
                out.extend_from_slice(&next_part);
                parts += 1;
            } else {
                self.pos = plus_pos;
                break;
            }
        }
        if out.is_empty() {
            self.pos = start;
            return None;
        }
        Some(out)
    }

    fn try_fold_const_string_atom(&mut self, max_len: usize) -> Option<Vec<u8>> {
        let start = self.pos;
        let tok = self.peek()?.clone();
        if tok.kind == TokKind::String {
            let decoded = decode_js_string(self.text(&tok));
            if decoded.len() <= max_len {
                self.bump();
                return Some(decoded);
            }
            return None;
        }
        if tok.kind == TokKind::Ident {
            let first = decode_js_ident(self.text(&tok));
            // `atob("...")` or `window.atob("...")` / `self.atob("...")`
            // `String.fromCharCode(97, 108, ...)` or `fromCharCode(...)`
            let mut callee = first.into_owned();
            self.bump();
            if self.peek_kind() == Some(TokKind::Dot) {
                self.bump();
                if let Some(prop) = self.peek().cloned()
                    && prop.kind == TokKind::Ident
                {
                    callee = decode_js_ident(self.text(&prop)).into_owned();
                    self.bump();
                } else {
                    self.pos = start;
                    return None;
                }
            }
            if self.peek_kind() != Some(TokKind::LParen) {
                self.pos = start;
                return None;
            }
            self.bump(); // '('
            if callee.eq_ignore_ascii_case(b"fromCharCode") {
                let mut bytes = Vec::new();
                let mut count = 0usize;
                while let Some(arg) = self.peek().cloned() {
                    if arg.kind == TokKind::RParen {
                        self.bump();
                        return (!bytes.is_empty()).then_some(bytes);
                    }
                    if arg.kind != TokKind::Number || count >= max_len.min(128) {
                        break;
                    }
                    let raw = self.text(&arg);
                    let code = parse_js_u32_num(raw)?;
                    if (0x20..=0x7e).contains(&code) || matches!(code, 0x09 | 0x0a | 0x0d) {
                        bytes.push(code as u8);
                    } else {
                        break;
                    }
                    count += 1;
                    self.bump();
                    if self.peek_kind() == Some(TokKind::Comma) {
                        self.bump();
                    }
                }
                self.pos = start;
                return None;
            }
            if callee.eq_ignore_ascii_case(b"atob")
                && let Some(arg) = self.peek().cloned()
                && arg.kind == TokKind::String
            {
                let b64 = decode_js_string(self.text(&arg));
                self.bump();
                if self.peek_kind() == Some(TokKind::RParen) {
                    self.bump();
                    if let Some(decoded) = decode_ascii_base64(&b64, max_len) {
                        return Some(decoded);
                    }
                }
                self.pos = start;
                return None;
            }
            self.pos = start;
        }
        None
    }

    fn parse_primary(&mut self) -> ExprInfo {
        let Some(tok) = self.peek().cloned() else {
            return ExprInfo::default();
        };
        match tok.kind {
            TokKind::Ident => {
                let ident = decode_js_ident(self.text(&tok)).into_owned();
                self.bump();
                if ident.as_slice() == b"function" {
                    // Function expression `function [name](params) { body }`
                    if self.peek_kind() == Some(TokKind::Ident) {
                        self.bump();
                    }
                    if self.peek_kind() == Some(TokKind::LParen) {
                        self.parse_paren_group();
                    }
                    if self.peek_kind() == Some(TokKind::LBrace) {
                        self.parse_stmt();
                    }
                    return ExprInfo {
                        is_callable: true,
                        is_iife_or_chain_call: true,
                        ..ExprInfo::default()
                    };
                }
                let is_const_truthy = ident.as_slice() == b"true";
                let is_this = ident.as_slice() == b"this";
                let is_db = ident.eq_ignore_ascii_case(b"db");
                let is_redis = ident.eq_ignore_ascii_case(b"redis");
                let is_sink = is_dom_assign_sink(&ident);
                let callable = !is_js_keyword_non_callee(&ident) || ident.as_slice() == b"import";
                ExprInfo {
                    root_ident: Some(ident.clone()),
                    last_ident: Some(ident),
                    member_depth: 0,
                    had_computed_member: false,
                    is_callable: callable,
                    is_iife_or_chain_call: false,
                    is_sink_target: is_sink,
                    is_this_chain: is_this,
                    is_db_root: is_db,
                    is_redis_root: is_redis,
                    is_const_truthy,
                    const_val: if is_const_truthy {
                        Some(b"true".to_vec())
                    } else {
                        None
                    },
                }
            }
            TokKind::String => {
                let decoded = decode_js_string(self.text(&tok));
                self.bump();
                ExprInfo {
                    const_val: Some(decoded),
                    ..ExprInfo::default()
                }
            }
            TokKind::Number => {
                let raw = self.text(&tok).to_vec();
                let truthy = raw.as_slice() != b"0";
                self.bump();
                ExprInfo {
                    is_const_truthy: truthy,
                    const_val: Some(raw),
                    ..ExprInfo::default()
                }
            }
            TokKind::Regex => {
                self.bump();
                ExprInfo::default()
            }
            TokKind::TemplateNoSub | TokKind::TemplateHead => {
                self.parse_template_literal();
                ExprInfo::default()
            }
            TokKind::LParen => {
                let ok = self.parse_paren_group();
                if !ok {
                    self.saw_syntax_error = true;
                }
                // Check for arrow function `(...) => ...`
                if self.peek_kind() == Some(TokKind::Arrow) {
                    self.bump();
                    if self.peek_kind() == Some(TokKind::LBrace) {
                        self.parse_stmt();
                    } else {
                        self.parse_expr();
                    }
                    return ExprInfo {
                        is_callable: true,
                        is_iife_or_chain_call: true,
                        ..ExprInfo::default()
                    };
                }
                // Parenthesized expression may itself be an IIFE callee `(alert)(1)` or `(0,eval)('...')`.
                ExprInfo {
                    is_callable: true,
                    is_iife_or_chain_call: true,
                    ..ExprInfo::default()
                }
            }
            TokKind::LBracket => {
                self.bump();
                let mut n = 0;
                while self.pos < self.tokens.len()
                    && self.peek_kind() != Some(TokKind::RBracket)
                    && n < 64
                {
                    n += 1;
                    if self.peek_kind() == Some(TokKind::Comma) {
                        self.bump();
                        continue;
                    }
                    let before = self.pos;
                    self.parse_expr();
                    if self.pos == before {
                        self.saw_syntax_error = true;
                        self.bump();
                    }
                }
                if self.peek_kind() == Some(TokKind::RBracket) {
                    self.bump();
                } else {
                    if n >= 64 && self.pos < self.tokens.len() {
                        self.out.over_budget = true;
                    }
                    self.saw_syntax_error = true;
                }
                ExprInfo::default()
            }
            TokKind::LBrace => {
                // Object literal `{ k: v, ... }`
                self.bump();
                let mut n = 0;
                while self.pos < self.tokens.len()
                    && self.peek_kind() != Some(TokKind::RBrace)
                    && n < 64
                {
                    n += 1;
                    let before = self.pos;
                    self.parse_expr();
                    if self.peek_kind() == Some(TokKind::Colon) {
                        self.bump();
                        self.parse_expr();
                    }
                    if self.peek_kind() == Some(TokKind::Comma) {
                        self.bump();
                    }
                    if self.pos == before {
                        self.saw_syntax_error = true;
                        self.bump();
                    }
                }
                if self.peek_kind() == Some(TokKind::RBrace) {
                    self.bump();
                } else {
                    if n >= 64 && self.pos < self.tokens.len() {
                        self.out.over_budget = true;
                    }
                    self.saw_syntax_error = true;
                }
                ExprInfo::default()
            }
            _ => {
                if self.strict_breakout {
                    self.saw_syntax_error = true;
                }
                ExprInfo::default()
            }
        }
    }

    fn parse_paren_group(&mut self) -> bool {
        if self.depth >= MAX_DEPTH {
            self.out.over_budget = true;
            return false;
        }
        if self.peek_kind() != Some(TokKind::LParen) {
            return false;
        }
        self.depth += 1;
        self.bump(); // '('
        let mut n = 0;
        while self.pos < self.tokens.len() && self.peek_kind() != Some(TokKind::RParen) && n < 64 {
            n += 1;
            let before = self.pos;
            self.parse_expr();
            if self.peek_kind() == Some(TokKind::Comma) {
                self.bump();
            } else if self.peek_kind() == Some(TokKind::Semicolon) {
                // `for (a; b; c)`
                self.bump();
            } else if self.pos == before {
                self.saw_syntax_error = true;
                self.bump();
            }
        }
        let closed = if self.peek_kind() == Some(TokKind::RParen) {
            self.bump();
            true
        } else {
            if n >= 64 && self.pos < self.tokens.len() {
                self.out.over_budget = true;
            }
            false
        };
        self.depth -= 1;
        closed
    }

    fn parse_template_literal(&mut self) {
        let Some(tok) = self.bump().cloned() else {
            return;
        };
        if tok.kind == TokKind::TemplateNoSub {
            return;
        }
        let mut parts = 0;
        while self.pos < self.tokens.len() && parts < 32 {
            parts += 1;
            self.parse_expr_list();
            match self.peek_kind() {
                Some(TokKind::TemplateTail) => {
                    self.bump();
                    break;
                }
                Some(TokKind::TemplateHead) => {
                    self.bump();
                }
                _ => {
                    self.saw_syntax_error = true;
                    break;
                }
            }
        }
        if parts >= 32 && self.pos < self.tokens.len() {
            self.out.over_budget = true;
        }
    }
}

#[derive(Default)]
struct ExprInfo {
    root_ident: Option<Vec<u8>>,
    last_ident: Option<Vec<u8>>,
    member_depth: usize,
    had_computed_member: bool,
    is_callable: bool,
    is_iife_or_chain_call: bool,
    is_sink_target: bool,
    is_this_chain: bool,
    is_db_root: bool,
    is_redis_root: bool,
    is_const_truthy: bool,
    const_val: Option<Vec<u8>>,
}

impl ExprInfo {
    fn push_member(&mut self, prop: Vec<u8>, computed: bool) {
        self.member_depth += 1;
        if computed {
            self.had_computed_member = true;
        }
        self.is_sink_target = is_dom_assign_sink(&prop);
        self.is_callable = true;
        self.last_ident = Some(prop);
        self.const_val = None;
        self.is_const_truthy = false;
    }

    fn is_bare_sleep_call(&self) -> bool {
        self.member_depth == 0
            && self
                .last_ident
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(b"sleep"))
    }

    fn is_high_callee(&self, is_new: bool) -> bool {
        if let Some(ref name) = self.last_ident
            && is_js_exec_sink_ident(name)
        {
            return true;
        }
        // Dynamic computed member call on a known global (`window['...']()`, `self[...]()`),
        // or chained/IIFE call (`(function(){})()`, `Function('...')()`), or `new Function(...)`.
        if self.had_computed_member
            && self.root_ident.as_deref().is_some_and(|r| {
                r.eq_ignore_ascii_case(b"window")
                    || r.eq_ignore_ascii_case(b"self")
                    || r.eq_ignore_ascii_case(b"top")
                    || r.eq_ignore_ascii_case(b"parent")
                    || r.eq_ignore_ascii_case(b"globalThis")
                    || r.eq_ignore_ascii_case(b"document")
                    || r.eq_ignore_ascii_case(b"this")
            })
        {
            return true;
        }
        if self.is_iife_or_chain_call {
            return true;
        }
        is_new
            && self
                .last_ident
                .as_deref()
                .is_some_and(is_js_exec_sink_ident)
    }

    fn is_mongo_db_method_call(&self) -> bool {
        self.is_db_root
            && self.member_depth >= 1
            && self.last_ident.as_deref().is_some_and(is_mongo_method)
    }

    fn is_redis_call(&self) -> bool {
        self.is_redis_root
            && self.member_depth == 1
            && self.last_ident.as_deref().is_some_and(|m| {
                m.eq_ignore_ascii_case(b"call") || m.eq_ignore_ascii_case(b"pcall")
            })
    }
}

fn parse_js_u32_num(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() {
        return None;
    }
    if raw.len() > 2 && raw[0] == b'0' && (raw[1] == b'x' || raw[1] == b'X') {
        let s = std::str::from_utf8(&raw[2..]).ok()?;
        return u32::from_str_radix(s, 16).ok();
    }
    let s = std::str::from_utf8(raw).ok()?;
    s.parse::<u32>().ok()
}

fn decode_ascii_base64(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3 / 4).min(max_out));
    let mut buf = [0u8; 4];
    let mut n = 0usize;
    let mut pad = 0usize;
    for &b in input {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            pad += 1;
            buf[n] = 0;
            n += 1;
        } else {
            if pad > 0 {
                return None;
            }
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' | b'-' => 62,
                b'/' | b'_' => 63,
                _ => return None,
            };
            buf[n] = v;
            n += 1;
        }
        if n == 4 {
            let b0 = (buf[0] << 2) | (buf[1] >> 4);
            let b1 = (buf[1] << 4) | (buf[2] >> 2);
            let b2 = (buf[2] << 6) | buf[3];
            let push_ok = |out: &mut Vec<u8>, c: u8| -> bool {
                if out.len() >= max_out {
                    return false;
                }
                if (0x20..=0x7e).contains(&c) || matches!(c, b'\t' | b'\r' | b'\n') {
                    out.push(c);
                    true
                } else {
                    false
                }
            };
            if !push_ok(&mut out, b0) {
                return None;
            }
            if pad < 2 && !push_ok(&mut out, b1) {
                return None;
            }
            if pad < 1 && !push_ok(&mut out, b2) {
                return None;
            }
            n = 0;
            pad = 0;
        }
    }
    if n != 0 || out.is_empty() {
        return None;
    }
    Some(out)
}
