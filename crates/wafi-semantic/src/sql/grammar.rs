//! The grammar: one pass over the tokens that follow a breakout point,
//! alternating between "an operand is due" and "an operator is due". It is a
//! permissive superset of SQL expressions, SELECT lists and the clauses an
//! injection appends. No recursion and no stack: parentheses are counted.

use super::lexer::{Kind, Lexer, Token};

/// Tokens walked in one context before giving up.
const MAX_TOKENS: u32 = 4096;

/// What the walk saw.
#[derive(Debug, Default)]
pub(super) struct Seen {
    pub boolean: bool,
    pub comparison: bool,
    pub constant_comparison: bool,
    /// True when the only constant comparison saw an unterminated prose-like
    /// string tail (e.g. JS error `Unexpected token '<';url:...`).
    pub unterminated_prose_cmp: bool,
    /// `OR 1`, `OR true`: a condition that is true by itself.
    pub true_condition: bool,
    pub union_select: bool,
    /// True when `UNION SELECT` included genuine SQL projection/clause structure
    /// (literal, `*`, variable, function/parens, comma list, operator, or `FROM`),
    /// rather than a lone bare prose word.
    pub union_sql_item: bool,
    pub stacked: bool,
    pub dangerous: bool,
    pub file_write: bool,
    pub procedure: bool,
    pub subquery: bool,
    pub function: bool,
    pub operator: bool,
    pub order_by: bool,
    pub order_by_position: bool,
    pub closed_paren: bool,
    /// A comment cut off the rest of the statement.
    pub truncated: bool,
    /// The first operand is a bare identifier.
    pub word_head: bool,
    /// The tokens up to the end form valid SQL.
    pub complete: bool,
    pub over_budget: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Keyword {
    And,
    Or,
    Xor,
    Not,
    Unary,
    True,
    False,
    Null,
    Select,
    Union,
    All,
    From,
    Order,
    Group,
    By,
    Into,
    Outfile,
    Compare,
    Arithmetic,
    Clause,
    Join,
    Trailer,
    Procedure,
    Waitfor,
    Statement(Statement),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Statement {
    Select,
    Insert,
    Update,
    Delete,
    Schema,
    Truncate,
    Exec,
    Declare,
    Shutdown,
    Set,
    Use,
    Grant,
    Show,
    Call,
    Begin,
    Copy,
}

fn keyword(word: &[u8]) -> Option<Keyword> {
    use Keyword as K;
    use Statement as S;
    let mut buf = [0u8; 16];
    let lower = buf.get_mut(..word.len())?;
    lower.copy_from_slice(word);
    lower.make_ascii_lowercase();
    Some(match &*lower {
        b"and" => K::And,
        b"or" => K::Or,
        b"xor" => K::Xor,
        b"not" => K::Not,
        b"binary" | b"distinct" | b"distinctrow" | b"case" | b"exists" | b"interval" | b"top" => {
            K::Unary
        }
        b"true" => K::True,
        b"false" => K::False,
        b"null" => K::Null,
        b"select" => K::Select,
        b"union" | b"intersect" | b"except" | b"minus" => K::Union,
        b"all" => K::All,
        b"from" => K::From,
        b"order" => K::Order,
        b"group" => K::Group,
        b"by" => K::By,
        b"into" => K::Into,
        b"outfile" | b"dumpfile" => K::Outfile,
        b"like" | b"rlike" | b"regexp" | b"ilike" | b"glob" | b"in" | b"between" | b"is"
        | b"sounds" => K::Compare,
        b"div" | b"mod" => K::Arithmetic,
        b"where" | b"having" | b"on" | b"when" | b"then" | b"else" | b"limit" | b"offset"
        | b"as" | b"collate" | b"escape" => K::Clause,
        b"join" | b"inner" | b"left" | b"right" | b"cross" | b"outer" | b"natural" | b"full" => {
            K::Join
        }
        b"end" | b"asc" | b"desc" => K::Trailer,
        b"procedure" => K::Procedure,
        b"waitfor" => K::Waitfor,
        b"insert" | b"replace" => K::Statement(S::Insert),
        b"update" => K::Statement(S::Update),
        b"delete" => K::Statement(S::Delete),
        b"drop" | b"create" | b"alter" | b"rename" => K::Statement(S::Schema),
        b"truncate" => K::Statement(S::Truncate),
        b"exec" | b"execute" => K::Statement(S::Exec),
        b"declare" => K::Statement(S::Declare),
        b"shutdown" => K::Statement(S::Shutdown),
        b"set" => K::Statement(S::Set),
        b"use" => K::Statement(S::Use),
        b"grant" | b"revoke" => K::Statement(S::Grant),
        b"show" => K::Statement(S::Show),
        b"call" => K::Statement(S::Call),
        b"begin" => K::Statement(S::Begin),
        b"copy" => K::Statement(S::Copy),
        _ => return None,
    })
}

fn is_one_of(word: &[u8], list: &[&str]) -> bool {
    list.iter().any(|w| word.eq_ignore_ascii_case(w.as_bytes()))
}

/// Functions that delay, read files, reach the network or run code.
const DANGEROUS_FUNCTIONS: &[&str] = &[
    "sleep",
    "benchmark",
    "pg_sleep",
    "load_file",
    "extractvalue",
    "updatexml",
    "randomblob",
    "load_extension",
    "pg_read_file",
    "pg_ls_dir",
    "lo_import",
    "lo_export",
    "openrowset",
    "opendatasource",
    "sys_exec",
    "sys_eval",
];

/// Names that are dangerous wherever an operand or statement uses them.
const DANGEROUS_NAMES: &[&str] = &[
    "xp_cmdshell",
    "sp_executesql",
    "sp_oacreate",
    "utl_inaddr",
    "utl_http",
    "dbms_pipe",
    "dbms_lock",
    "user_lock",
    "dbms_xmlgen",
    "ctxsys",
];

#[derive(Clone, Copy)]
enum Operand<'a> {
    Text,
    /// Any other constant.
    Value,
    Column(&'a [u8]),
}

enum Stop {
    /// The input ends, or a construct was confirmed, with valid SQL.
    Complete,
    Invalid,
}

struct Walk<'a> {
    lexer: Lexer<'a>,
    quoted: bool,
    seen: Seen,
    depth: u32,
    budget: u32,
    operand_due: bool,
    /// Operands and operators after the head, closing parentheses aside.
    steps: u32,
    /// Per-paren-depth bitmask of whether we are inside a `SELECT` item list.
    in_select_mask: u32,
    /// Per-paren-depth bitmask of whether we are inside a `FROM` table/derived-table clause.
    in_from_mask: u32,
    in_list: bool,
    in_union: bool,
    aliased: bool,
    union_pending: bool,
    after_boolean: bool,
    compare_pending: bool,
    lhs: Option<Operand<'a>>,
    /// The previous token was a word that `(` would call.
    callee: Option<&'a [u8]>,
    after_open: bool,
    true_pending: bool,
}

impl<'a> Walk<'a> {
    #[inline]
    fn depth_bit(&self) -> u32 {
        1u32 << self.depth.min(31)
    }

    #[inline]
    fn in_select(&self) -> bool {
        (self.in_select_mask & self.depth_bit()) != 0
    }

    #[inline]
    fn set_in_select(&mut self, val: bool) {
        let bit = self.depth_bit();
        if val {
            self.in_select_mask |= bit;
        } else {
            self.in_select_mask &= !bit;
        }
    }

    #[inline]
    fn in_from(&self) -> bool {
        (self.in_from_mask & self.depth_bit()) != 0
    }

    #[inline]
    fn set_in_from(&mut self, val: bool) {
        let bit = self.depth_bit();
        if val {
            self.in_from_mask |= bit;
        } else {
            self.in_from_mask &= !bit;
        }
    }

    fn next(&mut self) -> Result<Option<Token>, Stop> {
        if self.budget == 0 {
            self.seen.over_budget = true;
            return Err(Stop::Invalid);
        }
        self.budget -= 1;
        Ok(self.lexer.next_token())
    }

    fn word(&self, token: Token) -> Option<Keyword> {
        (token.kind == Kind::Word)
            .then(|| keyword(self.lexer.text(token)))
            .flatten()
    }

    fn operand(&mut self, operand: Operand<'a>) {
        self.operand_with_meta(operand, false);
    }

    fn operand_with_meta(&mut self, operand: Operand<'a>, unterminated_prose: bool) {
        if self.compare_pending {
            self.compare_pending = false;
            self.seen.comparison = true;
            let constant = match (self.lhs, operand) {
                (Some(Operand::Column(a)), Operand::Column(b)) => a.eq_ignore_ascii_case(b),
                (Some(Operand::Column(_)) | None, _) | (_, Operand::Column(_)) => false,
                _ => true,
            };
            if constant {
                if !self.seen.constant_comparison {
                    self.seen.unterminated_prose_cmp = unterminated_prose;
                } else if !unterminated_prose {
                    self.seen.unterminated_prose_cmp = false;
                }
                self.seen.constant_comparison = true;
            }
        }
        if self.in_union && matches!(operand, Operand::Value | Operand::Text) {
            self.seen.union_sql_item = true;
        }
        self.lhs = Some(operand);
        self.operand_due = false;
        self.aliased = false;
        self.seen.union_select |= std::mem::take(&mut self.union_pending);
    }

    fn operator(&mut self) {
        self.seen.operator = true;
        if self.in_union {
            self.seen.union_sql_item = true;
        }
        self.operand_due = true;
        self.aliased = false;
        self.true_pending = false;
        self.steps += 1;
    }

    fn boolean(&mut self) {
        self.commit_true();
        self.operator();
        self.seen.boolean = true;
        self.after_boolean = true;
    }

    fn compare(&mut self) {
        self.operator();
        self.compare_pending = true;
    }

    /// A literal condition stands alone once nothing extends it.
    fn commit_true(&mut self) {
        self.seen.true_condition |= std::mem::take(&mut self.true_pending);
    }

    fn want_operand(&mut self, token: Token) -> Result<(), Stop> {
        let text = self.lexer.text(token);
        let after_boolean = std::mem::take(&mut self.after_boolean);
        match token.kind {
            Kind::Number => {
                self.true_pending = after_boolean && text.iter().any(|b| (b'1'..=b'9').contains(b));
                self.seen.order_by_position |= self.seen.order_by;
                self.operand(Operand::Value);
            }
            Kind::Str { terminated } => {
                let unterminated_prose = !terminated && {
                    let body = text.get(1..).unwrap_or(&[]);
                    (body.len() > 8
                        && matches!(
                            body[0],
                            b';' | b',' | b'.' | b':' | b')' | b']' | b' ' | b'\t'
                        ))
                        || (body.len() > 24 && body.contains(&b' '))
                };
                self.operand_with_meta(Operand::Text, unterminated_prose);
            }
            Kind::Variable | Kind::Name => {
                if self.in_union {
                    self.seen.union_sql_item = true;
                }
                self.operand(Operand::Column(text));
            }
            Kind::Open => {
                if self.in_union {
                    self.seen.union_sql_item = true;
                }
                self.depth += 1;
                self.set_in_select(false);
                self.set_in_from(false);
                self.after_open = true;
                self.after_boolean = after_boolean;
            }
            Kind::Close if self.after_open && self.depth > 0 => {
                self.depth -= 1;
                self.operand_due = false;
            }
            Kind::Arithmetic if matches!(text, b"-" | b"+" | b"~" | b"!") => {
                self.after_boolean = after_boolean;
            }
            Kind::Arithmetic if text == b"*" && (self.in_select() || self.after_open) => {
                self.operand(Operand::Value);
            }
            // MSSQL's `database..table`.
            Kind::Dot if token.start > 0 && self.lexer.byte(token.start - 1) == b'.' => {}
            Kind::Word => match keyword(text) {
                Some(Keyword::Not | Keyword::Unary | Keyword::All) => {
                    self.after_boolean = after_boolean;
                }
                Some(Keyword::Select) => {
                    self.set_in_select(true);
                    self.set_in_from(false);
                    self.seen.subquery |= self.depth > 0;
                }
                Some(Keyword::True) => {
                    self.true_pending = after_boolean;
                    self.operand(Operand::Value);
                }
                Some(Keyword::False | Keyword::Null) => self.operand(Operand::Value),
                // `CASE WHEN`.
                Some(Keyword::Clause) if text.eq_ignore_ascii_case(b"when") => {}
                // SQLite's `like(pattern, text)` and `glob(..)`.
                Some(Keyword::Compare) if self.peek_kind() == Some(Kind::Open) => {
                    self.callee = Some(text);
                    self.operand(Operand::Column(text));
                }
                Some(
                    Keyword::And
                    | Keyword::Or
                    | Keyword::Xor
                    | Keyword::From
                    | Keyword::Union
                    | Keyword::Order
                    | Keyword::Group
                    | Keyword::By
                    | Keyword::Into
                    | Keyword::Compare
                    | Keyword::Clause,
                ) => return Err(Stop::Invalid),
                _ => {
                    self.seen.dangerous |= is_one_of(text, DANGEROUS_NAMES);
                    self.callee = Some(text);
                    self.operand(Operand::Column(text));
                }
            },
            _ => return Err(Stop::Invalid),
        }
        Ok(())
    }

    fn want_operator(&mut self, token: Token, callee: Option<&'a [u8]>) -> Result<(), Stop> {
        match token.kind {
            Kind::Compare => self.compare(),
            Kind::Arithmetic => self.operator(),
            Kind::Logical => self.boolean(),
            Kind::Open => {
                let Some(name) = callee else {
                    return Err(Stop::Invalid);
                };
                self.seen.function = true;
                if self.in_union {
                    self.seen.union_sql_item = true;
                }
                self.seen.dangerous |= is_one_of(name, DANGEROUS_FUNCTIONS);
                self.true_pending = false;
                self.depth += 1;
                self.set_in_select(false);
                self.set_in_from(false);
                self.operand_due = true;
                self.aliased = false;
                self.after_open = true;
                self.steps += 1;
            }
            Kind::Close => {
                self.commit_true();
                if self.depth > 0 {
                    self.depth -= 1;
                } else if self.steps == 0 {
                    // Closes a parenthesis the application opened.
                    self.seen.closed_paren = true;
                } else {
                    return Err(Stop::Invalid);
                }
                self.lhs = None;
            }
            Kind::Comma if self.depth > 0 || self.in_select() || self.in_list => {
                if self.in_union {
                    self.seen.union_sql_item = true;
                }
                self.operand_due = true;
                self.aliased = false;
            }
            // Value list preceding a closing paren: `1,2) AND ...`, `0,1) AS T UNION SELECT ...`.
            Kind::Comma if self.depth == 0 && self.steps == 0 => {
                self.in_list = true;
                self.operand_due = true;
                self.aliased = false;
            }
            // A column list the application left open: `1,(select ..)`.
            Kind::Comma if self.opens_subquery() => {
                self.in_list = true;
                self.operand_due = true;
                self.aliased = false;
                self.steps += 1;
            }
            Kind::Dot => {
                self.operand_due = true;
                self.aliased = false;
            }
            Kind::Cast => match self.next()? {
                Some(t) if t.kind == Kind::Word => {}
                _ => return Err(Stop::Invalid),
            },
            // MySQL concatenates adjacent strings.
            Kind::Str { .. } if matches!(self.lhs, Some(Operand::Text)) => {}
            Kind::Semicolon => return self.stacked(),
            Kind::Word => return self.word_operator(token),
            _ => return Err(Stop::Invalid),
        }
        Ok(())
    }

    fn expect(&mut self, wanted: Keyword) -> Result<(), Stop> {
        match self.next()? {
            Some(token) if self.word(token) == Some(wanted) => Ok(()),
            _ => Err(Stop::Invalid),
        }
    }

    fn word_operator(&mut self, token: Token) -> Result<(), Stop> {
        let text = self.lexer.text(token);
        match keyword(text) {
            Some(Keyword::And | Keyword::Or | Keyword::Xor) => self.boolean(),
            Some(Keyword::Not | Keyword::Join | Keyword::Trailer) => {}
            Some(Keyword::Compare)
                if text.eq_ignore_ascii_case(b"in") && self.full_text_mode()? => {}
            Some(Keyword::Compare) if text.eq_ignore_ascii_case(b"sounds") => {
                let mut peek = self.lexer.clone();
                if peek.next_token().is_some_and(|t| {
                    t.kind == Kind::Word && peek.text(t).eq_ignore_ascii_case(b"like")
                }) {
                    let _ = self.next()?;
                }
                self.compare();
            }
            Some(Keyword::Compare) => self.compare(),
            Some(Keyword::Arithmetic) => self.operator(),
            Some(Keyword::Union) => return self.union(),
            Some(Keyword::From) => {
                self.commit_true();
                if self.in_union {
                    self.seen.union_sql_item = true;
                }
                self.set_in_select(false);
                self.set_in_from(true);
                self.in_list = false;
                self.aliased = false;
                self.operand_due = true;
                self.steps += 1;
            }
            Some(Keyword::Clause) => {
                self.commit_true();
                if self.in_union {
                    self.seen.union_sql_item = true;
                }
                if !text.eq_ignore_ascii_case(b"as") {
                    self.set_in_select(false);
                    self.set_in_from(false);
                    self.in_list = false;
                }
                self.aliased = false;
                self.operand_due = true;
                self.steps += 1;
            }
            Some(Keyword::Order | Keyword::Group) => {
                self.expect(Keyword::By)?;
                self.commit_true();
                if self.in_union {
                    self.seen.union_sql_item = true;
                }
                self.seen.order_by = true;
                self.set_in_select(false);
                self.set_in_from(false);
                self.in_list = true;
                self.aliased = false;
                self.operand_due = true;
                self.steps += 1;
            }
            Some(Keyword::Into) => {
                if self.in_union {
                    self.seen.union_sql_item = true;
                }
                if let Some(next) = self.next()? {
                    if self.word(next) == Some(Keyword::Outfile) {
                        self.seen.file_write = true;
                    } else if next.kind != Kind::Word && next.kind != Kind::Variable {
                        return Err(Stop::Invalid);
                    }
                }
                self.set_in_select(false);
                self.set_in_from(false);
                self.aliased = false;
                self.operand_due = true;
                self.steps += 1;
            }
            Some(Keyword::Procedure) => match self.next()? {
                Some(next) if is_one_of(self.lexer.text(next), &["analyse"]) => {
                    self.seen.procedure = true;
                    return Err(Stop::Complete);
                }
                _ => return Err(Stop::Invalid),
            },
            Some(Keyword::Waitfor) => return self.statement_after(Keyword::Waitfor),
            // MSSQL needs no `;` between statements.
            Some(Keyword::Statement(
                s @ (Statement::Exec | Statement::Declare | Statement::Shutdown),
            )) if self.quoted => return self.statement_after(Keyword::Statement(s)),
            // At most one implicit alias in a select list, a sort key, or after a FROM table / derived table.
            _ if (self.in_select() || self.in_from() || self.in_list) && !self.aliased => {
                self.aliased = true;
            }
            _ => return Err(Stop::Invalid),
        }
        Ok(())
    }

    fn peek_kind(&self) -> Option<Kind> {
        self.lexer.clone().next_token().map(|t| t.kind)
    }

    /// `(select`, `(case` or `(cast` comes next.
    fn opens_subquery(&self) -> bool {
        let mut peek = self.lexer.clone();
        peek.next_token().is_some_and(|t| t.kind == Kind::Open)
            && peek
                .next_token()
                .is_some_and(|t| is_one_of(peek.text(t), &["select", "case", "cast"]))
    }

    /// MySQL's `MATCH .. AGAINST (.. IN BOOLEAN MODE)`, after `IN`.
    fn full_text_mode(&mut self) -> Result<bool, Stop> {
        let mut peek = self.lexer.clone();
        let boolean = peek
            .next_token()
            .is_some_and(|t| is_one_of(peek.text(t), &["boolean", "natural"]));
        if boolean {
            for _ in 0..3 {
                match self.next()? {
                    Some(t) if is_one_of(self.lexer.text(t), &["mode"]) => return Ok(true),
                    Some(t) if t.kind == Kind::Word => {}
                    _ => break,
                }
            }
        }
        Ok(false)
    }

    fn union(&mut self) -> Result<(), Stop> {
        loop {
            let Some(token) = self.next()? else {
                return Err(Stop::Invalid);
            };
            match self.word(token) {
                Some(Keyword::All) => {}
                Some(Keyword::Unary) => {}
                Some(Keyword::Select) => break,
                _ if token.kind == Kind::Open => self.depth += 1,
                _ => return Err(Stop::Invalid),
            }
        }
        self.commit_true();
        self.union_pending = true;
        self.in_union = true;
        self.set_in_select(true);
        self.set_in_from(false);
        self.aliased = false;
        self.operand_due = true;
        self.steps += 1;
        Ok(())
    }

    /// After `;`: another statement, confirmed by the token it must have next.
    fn stacked(&mut self) -> Result<(), Stop> {
        self.commit_true();
        let Some(token) = self.next()? else {
            return Err(Stop::Complete);
        };
        // `;(select ..)`.
        if token.kind == Kind::Open {
            let mut next = self.next()?;
            while next.is_some_and(|t| t.kind == Kind::Open) {
                next = self.next()?;
            }
            return match next {
                Some(t) if self.word(t) == Some(Keyword::Select) => {
                    self.statement_after(Keyword::Statement(Statement::Select))
                }
                _ => Err(Stop::Invalid),
            };
        }
        if is_one_of(self.lexer.text(token), &["if"]) {
            return self.conditional_statement();
        }
        match self.word(token) {
            Some(Keyword::Select) => self.statement_after(Keyword::Statement(Statement::Select)),
            Some(k @ (Keyword::Statement(_) | Keyword::Waitfor)) => self.statement_after(k),
            _ if token.kind == Kind::Terminator => {
                self.truncate(token);
                Err(Stop::Complete)
            }
            _ => Err(Stop::Invalid),
        }
    }

    fn statement_after(&mut self, head: Keyword) -> Result<(), Stop> {
        let next = self.next()?;
        let kind = next.map(|t| t.kind);
        let text = next.map_or(&b""[..], |t| self.lexer.text(t));
        let is_word = kind == Some(Kind::Word);
        let confirmed = match head {
            Keyword::Waitfor => is_one_of(text, &["delay", "time"]),
            Keyword::Statement(statement) => match statement {
                Statement::Select => matches!(
                    kind,
                    Some(
                        Kind::Number
                            | Kind::Str { .. }
                            | Kind::Variable
                            | Kind::Word
                            | Kind::Name
                            | Kind::Open
                            | Kind::Arithmetic
                    )
                ),
                Statement::Insert => is_one_of(text, &["into"]),
                Statement::Delete => is_one_of(text, &["from"]),
                Statement::Schema => is_one_of(
                    text,
                    &[
                        "table",
                        "database",
                        "schema",
                        "view",
                        "procedure",
                        "function",
                        "trigger",
                        "user",
                        "index",
                        "or",
                        "login",
                        "role",
                    ],
                ),
                Statement::Truncate => is_word || kind == Some(Kind::Name),
                Statement::Exec => {
                    self.seen.dangerous |= is_one_of(text, DANGEROUS_NAMES);
                    is_word || matches!(kind, Some(Kind::Open | Kind::Variable))
                }
                Statement::Declare => kind == Some(Kind::Variable),
                Statement::Shutdown => matches!(
                    kind,
                    None | Some(Kind::Terminator | Kind::Semicolon | Kind::Word)
                ),
                Statement::Update => (is_word || kind == Some(Kind::Name)) && self.reaches_set()?,
                Statement::Set => {
                    kind == Some(Kind::Variable)
                        || is_word && self.next()?.is_some_and(|t| t.kind == Kind::Compare)
                }
                Statement::Use => {
                    is_word
                        && self
                            .next()?
                            .is_none_or(|t| matches!(t.kind, Kind::Terminator | Kind::Semicolon))
                }
                Statement::Grant => is_word,
                Statement::Show => is_one_of(
                    text,
                    &["databases", "tables", "columns", "grants", "variables"],
                ),
                Statement::Call => is_word && self.reaches_call()?,
                // A PL/SQL block; only one that runs a package an attack uses.
                Statement::Begin => {
                    let dangerous = is_one_of(text, DANGEROUS_NAMES);
                    self.seen.dangerous |= dangerous;
                    dangerous || is_one_of(text, &["declare"])
                }
                // PostgreSQL `COPY <table> TO/FROM '...'` or `COPY (...) TO PROGRAM '...'`.
                Statement::Copy => {
                    (is_word || matches!(kind, Some(Kind::Name | Kind::Open)))
                        && self.reaches_copy_dir()?
                }
            },
            _ => false,
        };
        if confirmed {
            self.seen.stacked = true;
            Err(Stop::Complete)
        } else {
            Err(Stop::Invalid)
        }
    }

    /// MSSQL's `;IF(condition) statement`. Scripts write `if (..)` too, so
    /// only statements no other language starts that way count.
    fn conditional_statement(&mut self) -> Result<(), Stop> {
        let mut depth = 0u32;
        loop {
            match self.next()?.map(|t| t.kind) {
                Some(Kind::Open) => depth += 1,
                Some(Kind::Close) if depth > 0 => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                Some(_) if depth > 0 => {}
                _ => return Err(Stop::Invalid),
            }
        }
        match self.next()?.and_then(|t| self.word(t)) {
            Some(Keyword::Select) => self.statement_after(Keyword::Statement(Statement::Select)),
            Some(k @ Keyword::Waitfor) => self.statement_after(k),
            Some(k @ Keyword::Statement(Statement::Exec | Statement::Schema)) => {
                self.statement_after(k)
            }
            _ => Err(Stop::Invalid),
        }
    }

    /// `CALL [schema.]procedure(`, after the first name.
    fn reaches_call(&mut self) -> Result<bool, Stop> {
        for _ in 0..3 {
            match self.next()?.map(|t| t.kind) {
                Some(Kind::Open) => return Ok(true),
                Some(Kind::Dot) if self.next()?.is_some_and(|t| t.kind == Kind::Word) => {}
                _ => break,
            }
        }
        Ok(false)
    }

    /// `UPDATE [schema.]table SET`.
    fn reaches_set(&mut self) -> Result<bool, Stop> {
        for _ in 0..5 {
            match self.next()? {
                Some(t) if t.kind == Kind::Word && is_one_of(self.lexer.text(t), &["set"]) => {
                    return Ok(true);
                }
                Some(t) if matches!(t.kind, Kind::Dot | Kind::Word | Kind::Name) => {}
                _ => break,
            }
        }
        Ok(false)
    }

    /// PostgreSQL `COPY <table> [(cols)] TO/FROM '...'` or `COPY (SELECT ...) TO PROGRAM '...'`.
    fn reaches_copy_dir(&mut self) -> Result<bool, Stop> {
        let mut depth = 0u32;
        for _ in 0..32 {
            let Some(t) = self.next()? else {
                break;
            };
            match t.kind {
                Kind::Open => depth += 1,
                Kind::Close if depth > 0 => depth -= 1,
                Kind::Word if depth == 0 && is_one_of(self.lexer.text(t), &["to", "from"]) => {
                    return Ok(true);
                }
                Kind::Terminator | Kind::Semicolon => break,
                _ => {}
            }
        }
        Ok(false)
    }

    /// `--` and `#` cut the statement only where a database reads them as a
    /// comment in running text: before a space or at the end.
    fn truncate(&mut self, token: Token) {
        let text = self.lexer.text(token);
        let after = match text {
            [b'#', rest @ ..] => rest.first(),
            [b'-', b'-', rest @ ..] => rest.first(),
            _ => None,
        };
        self.seen.truncated |= after.is_none_or(|&b| b <= 0x20 || b == b'-');
    }

    fn run(&mut self) -> Stop {
        loop {
            let token = match self.next() {
                Ok(Some(token)) => token,
                Ok(None) => return self.end(),
                Err(stop) => return stop,
            };
            if token.kind == Kind::Terminator {
                self.truncate(token);
                return self.end();
            }
            let callee = self.callee.take();
            let after_open = self.after_open;
            let result = if self.operand_due {
                let result = self.want_operand(token);
                if token.kind != Kind::Open {
                    self.after_open = false;
                }
                result
            } else {
                self.after_open = after_open && token.kind == Kind::Open;
                self.want_operator(token, callee)
            };
            if let Err(stop) = result {
                return stop;
            }
        }
    }

    fn end(&mut self) -> Stop {
        if self.operand_due {
            Stop::Invalid
        } else {
            self.commit_true();
            Stop::Complete
        }
    }
}

/// What the application wrote before the first token walked.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Before {
    /// Nothing: the input begins the expression.
    Nothing,
    /// A string the input closed with a quote.
    String,
    /// A number or other value the input is appended to.
    Value,
}

/// Walks `input` from `start`.
pub(super) fn walk(input: &[u8], start: usize, backslash: bool, before: Before) -> Seen {
    let quoted = before == Before::String;
    let mut walk = Walk {
        lexer: Lexer::new(input, start, backslash),
        quoted,
        seen: Seen::default(),
        depth: 0,
        budget: MAX_TOKENS,
        operand_due: before == Before::Nothing,
        steps: 0,
        in_select_mask: 0,
        in_from_mask: 0,
        in_list: false,
        in_union: false,
        aliased: false,
        union_pending: false,
        after_boolean: false,
        compare_pending: false,
        lhs: match before {
            Before::Nothing => None,
            Before::String => Some(Operand::Text),
            Before::Value => Some(Operand::Value),
        },
        callee: None,
        after_open: false,
        true_pending: false,
    };
    if before == Before::Nothing {
        let mut peek = walk.lexer.clone();
        let mut first = peek.next_token();
        while first.is_some_and(|t| t.kind == Kind::Open) {
            first = peek.next_token();
        }
        if let Some(token) = first {
            match walk.word(token) {
                // Appended to a statement: `UNION SELECT ...`.
                Some(Keyword::Union) => {
                    walk.operand_due = false;
                    walk.lhs = Some(Operand::Value);
                }
                None => walk.seen.word_head = token.kind == Kind::Word,
                Some(_) => {}
            }
        }
    }
    let stop = walk.run();
    walk.seen.complete = matches!(stop, Stop::Complete);
    walk.seen
}
