//! Bounded shell pipeline/command IR parser.
//!
//! Converts a [`lexer::Token`] stream (and nested `$(...)` / `` `...` ``
//! subshells iteratively up to [`lexer::MAX_SUBSHELL_DEPTH`]) into a flat list
//! of [`CommandNode`]s with structured `argv`, `redirects`, `env_assigns`, and
//! syntactic `relation` (`Start`, `Chained`, `Subshell`, `BraceExpanded`,
//! `Redirected`).

use std::borrow::Cow;
use std::ops::Range;

use super::lexer::{self, MAX_SUBSHELL_DEPTH, RedirKind, SepKind, TokKind, Token, Word};

const MAX_COMMANDS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmdRelation {
    /// First command in input with no preceding shell separator.
    Start,
    /// Preceded by a shell separator (`;`, `|`, `||`, `&`, `&&`, `\n`).
    Chained(SepKind),
    /// Inside `$(...)` or `` `...` `` command substitution.
    Subshell { backtick: bool },
    /// Expanded from bash brace syntax `{cmd,arg1,arg2}`.
    BraceExpanded,
    /// Inside a parenthesized subshell `(cmd ...)` or compound brace group `{ cmd; }`.
    Grouped,
}

#[derive(Debug, Clone)]
pub(crate) struct Redirect<'a> {
    pub kind: RedirKind,
    pub target: Word<'a>,
}

pub(crate) type EnvAssign<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>);

#[derive(Debug, Clone)]
pub(crate) struct CommandNode<'a> {
    pub relation: CmdRelation,
    pub argv: Vec<Word<'a>>,
    pub redirects: Vec<Redirect<'a>>,
    pub env_assigns: Vec<EnvAssign<'a>>,
    pub span: Range<usize>,
    /// True if followed by an explicit shell separator (`;`, `|`, `&&`, `||`, `&`, `\n`) or `)` / `}`.
    pub has_trailing_sep: bool,
    /// True if a `Grouped` command was immediately preceded by an explicit shell separator (`;{id}`).
    pub preceded_by_sep: bool,
    /// True if any token in this command had an unclosed quote.
    pub has_unclosed_quote: bool,
}

#[derive(Debug, Default)]
pub(crate) struct ParsedShell<'a> {
    pub commands: Vec<CommandNode<'a>>,
    pub over_budget: bool,
}

/// Check if a word is a shell environment assignment `NAME=VALUE` (POSIX identifier before `=`).
fn split_env_assign<'a>(word: &Word<'a>) -> Option<EnvAssign<'a>> {
    if word.whole_quoted {
        return None;
    }
    let eq = word.norm.iter().position(|&b| b == b'=')?;
    if eq == 0 {
        return None;
    }
    let name = &word.norm[..eq];
    if !(name[0].is_ascii_alphabetic() || name[0] == b'_') {
        return None;
    }
    if !name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    match &word.norm {
        Cow::Borrowed(b) => Some((Cow::Borrowed(&b[..eq]), Cow::Borrowed(&b[eq + 1..]))),
        Cow::Owned(v) => Some((
            Cow::Owned(v[..eq].to_vec()),
            Cow::Owned(v[eq + 1..].to_vec()),
        )),
    }
}

/// Parse `src` (and iteratively any nested command substitutions) into a flat
/// bounded list of [`CommandNode`]s.
pub(crate) fn parse<'a>(src: &'a [u8]) -> ParsedShell<'a> {
    let mut out = ParsedShell::default();
    let mut queue: Vec<(&'a [u8], usize, CmdRelation, usize)> = Vec::new();

    let lexed = lexer::lex(src);
    if lexed.over_budget {
        out.over_budget = true;
    }
    parse_tokens(
        src,
        0,
        &lexed.tokens,
        CmdRelation::Start,
        0,
        &mut queue,
        &mut out,
    );

    while let Some((slice, base_off, init_rel, depth)) = queue.pop() {
        if out.commands.len() >= MAX_COMMANDS {
            out.over_budget = true;
            break;
        }
        let lexed = lexer::lex(slice);
        if lexed.over_budget {
            out.over_budget = true;
        }
        parse_tokens(
            slice,
            base_off,
            &lexed.tokens,
            init_rel,
            depth,
            &mut queue,
            &mut out,
        );
    }

    out
}

fn parse_tokens<'a>(
    slice: &'a [u8],
    base_off: usize,
    tokens: &[Token<'a>],
    init_rel: CmdRelation,
    depth: usize,
    queue: &mut Vec<(&'a [u8], usize, CmdRelation, usize)>,
    out: &mut ParsedShell<'a>,
) {
    let mut rel = init_rel;
    let mut immediate_sep = false;
    let mut group_after_sep = false;
    let mut cur: Option<CommandNode<'a>> = None;
    let mut i = 0usize;

    let flush = |cur: &mut Option<CommandNode<'a>>,
                 trailing_sep: bool,
                 out: &mut ParsedShell<'a>| {
        if let Some(mut node) = cur.take() {
            node.has_trailing_sep = trailing_sep;
            if (!node.argv.is_empty() || !node.redirects.is_empty() || !node.env_assigns.is_empty())
                && out.commands.len() < MAX_COMMANDS
            {
                out.commands.push(node);
            }
        }
    };

    while i < tokens.len() {
        if out.commands.len() >= MAX_COMMANDS {
            out.over_budget = true;
            break;
        }
        let tok = &tokens[i];
        let abs_span = (base_off + tok.span.start)..(base_off + tok.span.end);

        match &tok.kind {
            TokKind::Sep(sep) => {
                flush(&mut cur, true, out);
                immediate_sep = matches!(
                    sep,
                    SepKind::Semi | SepKind::Pipe | SepKind::And | SepKind::Or
                );
                group_after_sep = false;
                rel = if matches!(init_rel, CmdRelation::Subshell { .. }) {
                    init_rel
                } else {
                    CmdRelation::Chained(*sep)
                };
                i += 1;
            }
            TokKind::LParen | TokKind::LBrace => {
                flush(&mut cur, false, out);
                group_after_sep = immediate_sep;
                immediate_sep = false;
                rel = if matches!(init_rel, CmdRelation::Subshell { .. }) {
                    init_rel
                } else {
                    CmdRelation::Grouped
                };
                i += 1;
            }
            TokKind::RParen | TokKind::RBrace => {
                immediate_sep = false;
                group_after_sep = false;
                // Attach any immediately following redirection `(cat /etc/passwd)>out` to the
                // grouped command before flushing!
                let mut attached = false;
                let mut j = i + 1;
                while j < tokens.len() {
                    if let TokKind::Redir { kind, .. } = tokens[j].kind
                        && let Some(TokKind::Word(target)) = tokens.get(j + 1).map(|t| &t.kind)
                    {
                        if let Some(ref mut node) = cur {
                            node.redirects.push(Redirect {
                                kind,
                                target: target.clone(),
                            });
                            node.span.end = base_off + tokens[j + 1].span.end;
                            attached = true;
                        }
                        j += 2;
                        continue;
                    }
                    break;
                }
                flush(&mut cur, true, out);
                i = if attached { j } else { i + 1 };
                if !matches!(init_rel, CmdRelation::Subshell { .. }) {
                    rel = CmdRelation::Chained(SepKind::Semi);
                }
            }
            TokKind::BraceList(words) => {
                flush(&mut cur, false, out);
                let mut node = CommandNode {
                    relation: if matches!(init_rel, CmdRelation::Subshell { .. }) {
                        init_rel
                    } else {
                        CmdRelation::BraceExpanded
                    },
                    argv: words.clone(),
                    redirects: Vec::new(),
                    env_assigns: Vec::new(),
                    span: abs_span,
                    has_trailing_sep: false,
                    preceded_by_sep: false,
                    has_unclosed_quote: words.iter().any(|w| w.unclosed_quote),
                };
                // Attach any following redirections (`{cat,/etc/passwd}>/tmp/x`).
                let mut j = i + 1;
                while j < tokens.len() {
                    if let TokKind::Redir { kind, .. } = tokens[j].kind
                        && let Some(TokKind::Word(target)) = tokens.get(j + 1).map(|t| &t.kind)
                    {
                        node.redirects.push(Redirect {
                            kind,
                            target: target.clone(),
                        });
                        node.span.end = base_off + tokens[j + 1].span.end;
                        j += 2;
                        continue;
                    }
                    break;
                }
                if out.commands.len() < MAX_COMMANDS {
                    out.commands.push(node);
                }
                i = j;
            }
            TokKind::Subshell { inner, backtick } => {
                if depth < MAX_SUBSHELL_DEPTH && !inner.is_empty() {
                    queue.push((
                        &slice[inner.clone()],
                        base_off + inner.start,
                        CmdRelation::Subshell {
                            backtick: *backtick,
                        },
                        depth + 1,
                    ));
                }
                // Record a placeholder arg if we are mid-command (`echo $(id)`).
                if let Some(ref mut node) = cur {
                    node.span.end = abs_span.end;
                }
                i += 1;
            }
            TokKind::Redir { kind, .. } => {
                let node = cur.get_or_insert_with(|| CommandNode {
                    relation: rel,
                    argv: Vec::new(),
                    redirects: Vec::new(),
                    env_assigns: Vec::new(),
                    span: abs_span.clone(),
                    has_trailing_sep: false,
                    preceded_by_sep: group_after_sep,
                    has_unclosed_quote: false,
                });
                node.span.end = abs_span.end;
                if let Some(TokKind::Word(target)) = tokens.get(i + 1).map(|t| &t.kind) {
                    node.redirects.push(Redirect {
                        kind: *kind,
                        target: target.clone(),
                    });
                    node.span.end = base_off + tokens[i + 1].span.end;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            TokKind::Word(w) => {
                immediate_sep = false;
                let node = cur.get_or_insert_with(|| CommandNode {
                    relation: rel,
                    argv: Vec::new(),
                    redirects: Vec::new(),
                    env_assigns: Vec::new(),
                    span: abs_span.clone(),
                    has_trailing_sep: false,
                    preceded_by_sep: group_after_sep,
                    has_unclosed_quote: false,
                });
                node.span.end = abs_span.end;
                if w.unclosed_quote {
                    node.has_unclosed_quote = true;
                }
                if node.argv.is_empty()
                    && let Some((k, v)) = split_env_assign(w)
                {
                    node.env_assigns.push((k, v));
                } else {
                    node.argv.push(w.clone());
                }
                i += 1;
            }
        }
    }

    flush(&mut cur, false, out);
}
