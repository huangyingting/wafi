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
    /// True if a redirection operator had no target word (`id<}&`): a syntax
    /// error, so the command never runs.
    pub has_dangling_redirect: bool,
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

    fold_shell_variables(&mut out.commands);

    out
}

/// Bounded forward variable-assignment folding (`a=ca;b=t;$a$b /etc/passwd`,
/// `${a}${b}`, `set a=who&set b=ami&%a%%b%`).
fn fold_shell_variables(commands: &mut [CommandNode<'_>]) {
    const MAX_VARS: usize = 16;
    const MAX_VAL_LEN: usize = 128;
    const MAX_EXPANDED: usize = 256;

    // Fast path: skip allocation unless at least one assignment exists.
    let has_assign = commands.iter().any(|c| {
        !c.env_assigns.is_empty()
            || (c.argv.len() >= 2
                && c.argv[0].norm.eq_ignore_ascii_case(b"set")
                && c.argv[1].norm.contains(&b'='))
    });
    if !has_assign {
        return;
    }

    let mut env: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let set_var = |env: &mut Vec<(Vec<u8>, Vec<u8>)>, k: &[u8], v: &[u8]| {
        if k.is_empty() || k.len() > 32 || v.len() > MAX_VAL_LEN {
            return;
        }
        if let Some(slot) = env.iter_mut().find(|(ek, _)| ek.as_slice() == k) {
            slot.1.clear();
            slot.1.extend_from_slice(v);
        } else if env.len() < MAX_VARS {
            env.push((k.to_vec(), v.to_vec()));
        }
    };

    for node in commands.iter_mut() {
        // Pure POSIX assignment (`a=ca; b=t;`).
        if node.argv.is_empty() && !node.env_assigns.is_empty() {
            for (k, v) in &node.env_assigns {
                set_var(&mut env, k, v);
            }
            continue;
        }
        // Windows `set a=who` assignment.
        if node.argv.len() >= 2
            && node.argv[0].norm.eq_ignore_ascii_case(b"set")
            && let Some(eq) = node.argv[1].norm.iter().position(|&b| b == b'=')
            && eq > 0
        {
            let k = &node.argv[1].norm[..eq];
            let v = &node.argv[1].norm[eq + 1..];
            if k.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_') {
                set_var(&mut env, k, v);
                continue;
            }
        }
        if env.is_empty() {
            continue;
        }
        for w in &mut node.argv {
            if !w.norm.contains(&b'$') && !w.norm.contains(&b'%') {
                continue;
            }
            if let Some(expanded) = expand_vars_in_word(&w.norm, &env, MAX_EXPANDED) {
                w.norm = Cow::Owned(expanded);
                w.obfuscated = true;
            }
        }
    }
}

fn expand_vars_in_word(raw: &[u8], env: &[(Vec<u8>, Vec<u8>)], max_len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len().min(max_len));
    let mut changed = false;
    let mut i = 0usize;
    while i < raw.len() && out.len() < max_len {
        if raw[i] == b'$' {
            if raw.get(i + 1) == Some(&b'{')
                && let Some(rel_end) = raw[i + 2..].iter().take(40).position(|&c| c == b'}')
            {
                let spec = &raw[i + 2..i + 2 + rel_end];
                let (name, slice_spec) = match spec.iter().position(|&c| c == b':') {
                    Some(c) => (&spec[..c], Some(&spec[c + 1..])),
                    None => (spec, None),
                };
                if let Some((_, val)) = env.iter().find(|(k, _)| k.as_slice() == name) {
                    let sub = apply_var_slice(val, slice_spec);
                    let take = sub.len().min(max_len - out.len());
                    out.extend_from_slice(&sub[..take]);
                    changed = true;
                    i = i + 2 + rel_end + 1;
                    continue;
                }
            } else if raw
                .get(i + 1)
                .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
            {
                let mut end = i + 2;
                while end < raw.len() && (raw[end].is_ascii_alphanumeric() || raw[end] == b'_') {
                    end += 1;
                }
                let name = &raw[i + 1..end];
                if let Some((_, val)) = env.iter().find(|(k, _)| k.as_slice() == name) {
                    let take = val.len().min(max_len - out.len());
                    out.extend_from_slice(&val[..take]);
                    changed = true;
                    i = end;
                    continue;
                }
            }
        } else if raw[i] == b'%'
            && let Some(rel_end) = raw[i + 1..].iter().take(40).position(|&c| c == b'%')
            && rel_end > 0
        {
            let spec = &raw[i + 1..i + 1 + rel_end];
            let (name, slice_spec) = if let Some(c) = spec.windows(2).position(|w| w == b":~") {
                (&spec[..c], Some(&spec[c + 2..]))
            } else {
                (spec, None)
            };
            if let Some((_, val)) = env.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
                let sub = apply_var_slice(val, slice_spec);
                let take = sub.len().min(max_len - out.len());
                out.extend_from_slice(&sub[..take]);
                changed = true;
                i = i + 1 + rel_end + 1;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    changed.then_some(out)
}

fn apply_var_slice<'a>(val: &'a [u8], spec: Option<&[u8]>) -> &'a [u8] {
    let Some(s) = spec else {
        return val;
    };
    // Handles both POSIX `${v:start:len}` and cmd `%v:~start,len%`.
    let sep = s.iter().position(|&c| c == b':' || c == b',');
    let (start_b, len_b) = match sep {
        Some(p) => (&s[..p], Some(&s[p + 1..])),
        None => (s, None),
    };
    let Ok(start_str) = std::str::from_utf8(start_b) else {
        return val;
    };
    let Ok(start) = start_str.trim().parse::<usize>() else {
        return val;
    };
    if start >= val.len() {
        return b"";
    }
    let rest = &val[start..];
    if let Some(lb) = len_b
        && let Ok(ls) = std::str::from_utf8(lb)
        && let Ok(len) = ls.trim().parse::<usize>()
    {
        &rest[..rest.len().min(len)]
    } else {
        rest
    }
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
                    has_dangling_redirect: false,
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
                    has_dangling_redirect: false,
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
                    node.has_dangling_redirect = true;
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
                    has_dangling_redirect: false,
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
