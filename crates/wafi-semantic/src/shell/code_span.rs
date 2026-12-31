//! Markdown code spans in prose (#177): ``Use `kubectl get pods` to list all
//! pods in the namespace.`` A shell that is handed this text runs the command
//! between the backticks, so the analyser reports it. In a ticket, a comment
//! or a chat message it is how people write about commands.
//!
//! The analysis is not told to trust the text. The spans that only name a
//! harmless command are replaced, and the value is analysed again: whatever
//! else it holds, a command outside the spans or a span that is not harmless,
//! is found as if the harmless spans were not there.
//!
//! What counts as harmless is a list of commands, not a list of dangers: a
//! command that is not listed is reported as before. Downloads, interpreters,
//! deletions, permissions, probes (`id`, `whoami`, `sleep`), separators,
//! redirections, expansions and paths outside the working directory never
//! qualify.

use super::{is_dangerous_command, is_secondary_command, is_sensitive_target};
use crate::profile::contains_ci;
use std::ops::Range;

/// The words of a sentence that must stand around the spans.
const MIN_PROSE_WORDS: usize = 5;

/// Commands that print something, whatever their (harmless) arguments.
const PRINTING: [&[u8]; 12] = [
    b"cat", b"dir", b"echo", b"export", b"head", b"less", b"ls", b"more", b"printf", b"set",
    b"tail", b"type",
];

/// Commands that are harmless with these subcommands only.
const WITH_SUBCOMMAND: [(&[u8], &[&[u8]]); 3] = [
    (
        b"kubectl",
        &[
            b"annotate",
            b"api-resources",
            b"api-versions",
            b"apply",
            b"auth",
            b"autoscale",
            b"cluster-info",
            b"completion",
            b"config",
            b"cordon",
            b"create",
            b"describe",
            b"diff",
            b"edit",
            b"explain",
            b"expose",
            b"get",
            b"kustomize",
            b"label",
            b"logs",
            b"patch",
            b"rollout",
            b"scale",
            b"taint",
            b"top",
            b"uncordon",
            b"version",
            b"wait",
        ],
    ),
    (
        b"docker",
        &[
            b"build", b"compose", b"history", b"images", b"info", b"inspect", b"logs", b"port",
            b"ps", b"restart", b"start", b"stats", b"tag", b"top", b"version",
        ],
    ),
    (
        b"systemctl",
        &[
            b"daemon-reload",
            b"enable",
            b"is-active",
            b"is-enabled",
            b"list-unit-files",
            b"list-units",
            b"reload",
            b"restart",
            b"show",
            b"start",
            b"status",
        ],
    ),
];

/// Subcommands of a subcommand (`docker compose exec`) that run or remove.
const ACTING: [&[u8]; 8] = [
    b"attach", b"cp", b"debug", b"delete", b"exec", b"rm", b"rmi", b"run",
];

/// Arguments that make a listed command read a secret or run foreign code.
const SECRET_OR_CODE: [&[u8]; 10] = [
    b"--raw",
    b"credential",
    b"id_rsa",
    b"image",
    b"passw",
    b"private",
    b"secret",
    b"shadow",
    b"token",
    b"wp-config",
];

/// Files that hold configuration, keys or a server's source code.
const PROTECTED_EXTENSIONS: [&[u8]; 10] = [
    b".conf",
    b".env",
    b".htaccess",
    b".htpasswd",
    b".ini",
    b".jsp",
    b".kdbx",
    b".key",
    b".pem",
    b".php",
];

/// The code spans of a value, backticks included.
pub(super) struct CodeSpans {
    /// What is harmless, at least one part: spans that only name a harmless
    /// command, and in fenced blocks the language and such lines.
    pub(super) harmless: Vec<Range<usize>>,
    /// All other spans.
    pub(super) others: Vec<Range<usize>>,
}

/// What a harmless substitution can be to the shell that reads on after it.
#[derive(Clone, Copy)]
pub(super) enum Becomes {
    /// A word: how the line is parsed, before anything runs.
    Word,
    /// An assignment, after which the next word can still be the command.
    Assignment,
    /// Nothing: it printed nothing (`` `cat empty` id `` runs `id`).
    Nothing,
}

impl Becomes {
    pub(super) const ALL: [Self; 3] = [Self::Word, Self::Assignment, Self::Nothing];
}

impl CodeSpans {
    /// `text` with every harmless span replaced, at the same length.
    pub(super) fn replaced(&self, text: &[u8], becomes: Becomes) -> Vec<u8> {
        let mut rest = text.to_vec();
        for span in &self.harmless {
            let code = &mut rest[span.clone()];
            match becomes {
                Becomes::Word => code.fill(b'x'),
                Becomes::Assignment => {
                    code.fill(b'x');
                    code[1] = b'=';
                }
                Becomes::Nothing => code.fill(b' '),
            }
        }
        rest
    }
}

/// The code spans of `text`, paired as a shell pairs backticks: each with the
/// next one, so that a fence (three in a row) is an empty pair and an opening
/// one. `None` when there is no harmless span, when the text around the spans
/// is no sentence, or when what stands in front of the value, or a comment in
/// it, could make a shell start the pairs one backtick later: it would then
/// run the text *between* two spans. One pass over `text`.
pub(super) fn harmless_code_spans(text: &[u8]) -> Option<CodeSpans> {
    let mut spans = CodeSpans {
        harmless: Vec::new(),
        others: Vec::new(),
    };
    let mut words = 0;
    let mut outside = 0;
    let mut in_comment = false;
    let mut fence = false;
    while let Some(open) = find_backtick(text, outside) {
        let close = find_backtick(text, open + 1)?;
        let prose = &text[outside..open];
        let code = &text[open + 1..close];
        in_comment = ends_in_comment(prose, in_comment);
        // A quote inside a span ends a string that the application opened,
        // an escaped backtick is no backtick, and a line end inside a span
        // ends a comment that hid its opening backtick.
        if prose.last() == Some(&b'\\')
            || code.iter().any(|b| matches!(b, b'\'' | b'\\' | 0))
            || in_comment && code.iter().any(|b| matches!(b, b'\n' | b'\r'))
        {
            return None;
        }
        words += prose_words(prose);
        let span = open..close + 1;
        if fence && open == outside {
            harmless_lines(code, open + 1, &mut spans.harmless);
        }
        fence = code.is_empty();
        if stands_free(text, open, close) && is_harmless(code) {
            spans.harmless.push(span);
        } else if !code.is_empty() {
            spans.others.push(span);
        }
        outside = close + 1;
    }
    words += prose_words(&text[outside..]);
    (words >= MIN_PROSE_WORDS && !spans.harmless.is_empty()).then_some(spans)
}

/// The harmless parts of a fenced block at `offset`: its language, and lines
/// that are a harmless command each.
fn harmless_lines(block: &[u8], offset: usize, harmless: &mut Vec<Range<usize>>) {
    let mut start = 0;
    for (number, line) in block.split(|&b| b == b'\n').enumerate() {
        let command = line.trim_ascii();
        // The last line has no line end: it is followed by the closing fence.
        let is_line = start + line.len() < block.len();
        if is_line && command.len() >= 2 {
            let label = number == 0 && line.len() == line.trim_ascii_start().len();
            if (label && names_language(command)) || is_harmless(command) {
                let at = offset + start + (line.len() - line.trim_ascii_start().len());
                harmless.push(at..at + command.len());
            }
        }
        start += line.len() + 1;
    }
}

/// Whether the text after a fence names the block's language and how to show
/// it (```` ```bash copy ````). A shell reads it as an interpreter that is to
/// run a file of that name in the working directory.
fn names_language(label: &[u8]) -> bool {
    let mut words = label.split(|&b| b == b' ');
    words
        .next()
        .is_some_and(|w| w.len() >= 2 && w.iter().all(u8::is_ascii_lowercase))
        && words.all(|w| w.iter().all(u8::is_ascii_alphabetic))
}

/// Whether a shell is inside a `#` comment at the end of `prose`.
fn ends_in_comment(prose: &[u8], in_comment: bool) -> bool {
    let line = prose
        .iter()
        .rposition(|b| matches!(b, b'\n' | b'\r'))
        .map(|at| at + 1);
    let last_line = &prose[line.unwrap_or(0)..];
    (in_comment && line.is_none())
        || last_line
            .iter()
            .enumerate()
            .any(|(at, &b)| b == b'#' && (at == 0 || !last_line[at - 1].is_ascii_alphanumeric()))
}

fn find_backtick(text: &[u8], from: usize) -> Option<usize> {
    text[from..]
        .iter()
        .position(|&b| b == b'`')
        .map(|at| from + at)
}

/// Whether the span is a word of its own. An injected substitution is glued
/// to what the application puts in front of it (`` name=`id` ``). Scripts
/// without spaces put their letters and punctuation next to it.
fn stands_free(text: &[u8], open: usize, close: usize) -> bool {
    let before = open.checked_sub(1).map(|at| text[at]);
    let after = text.get(close + 1).copied();
    before.is_none_or(|b| {
        b.is_ascii_whitespace() || !b.is_ascii() || matches!(b, b'(' | b'[' | b'*' | b'_')
    }) && after.is_none_or(|b| {
        b.is_ascii_whitespace()
            || !b.is_ascii()
            || matches!(
                b,
                b'.' | b',' | b':' | b';' | b'!' | b'?' | b')' | b']' | b'*' | b'_'
            )
    })
}

fn is_harmless(code: &[u8]) -> bool {
    // No separator, redirection, expansion, group or glob. Braces are
    // placeholders (`{{name}}`); with a comma they would expand.
    let plain = |b: &u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b' ' | b'-'
                    | b'_'
                    | b'.'
                    | b'/'
                    | b':'
                    | b','
                    | b'='
                    | b'@'
                    | b'+'
                    | b'"'
                    | b'{'
                    | b'}'
            )
    };
    if !code.iter().all(plain)
        || code.iter().filter(|&&b| b == b'"').count() % 2 == 1
        || code.contains(&b'{') && code.contains(&b',')
    {
        return false;
    }
    let mut words = code.split(|&b| b == b' ').filter(|w| !w.is_empty());
    let Some(mut command) = words.next() else {
        return false;
    };
    if command == b"sudo" {
        // `sudo` is judged by what it runs. A command that the analyser does
        // not report without `sudo` is not reported with it.
        let Some(run) = words.next() else {
            return true;
        };
        let is_name = run[0].is_ascii_lowercase()
            && run
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        if is_name && !is_dangerous_command(run) && !is_secondary_command(run) {
            return words.all(|a| !is_sensitive_target(a) && !names_secret_or_code(a));
        }
        command = run;
    }
    if PRINTING.contains(&command) {
        return words.all(is_harmless_argument);
    }
    let subcommand = words.next();
    let mut arguments = words.peekable();
    // A subcommand without anything to act on (`docker run`, `git clone`)
    // only names it. `kubectl proxy` needs nothing.
    if arguments.peek().is_none()
        && matches!(command, b"docker" | b"git" | b"kubectl")
        && subcommand.is_none_or(|s| s != b"proxy" && s.iter().all(u8::is_ascii_lowercase))
    {
        return true;
    }
    WITH_SUBCOMMAND.iter().any(|(name, subcommands)| {
        *name == command && subcommand.is_none_or(|s| subcommands.contains(&s))
    }) && arguments.all(|a| !ACTING.contains(&a) && is_harmless_argument(a))
}

fn is_harmless_argument(argument: &[u8]) -> bool {
    let a = argument.trim_ascii();
    // Only files below the working directory, and no hidden ones.
    let leaves_directory = a.windows(2).any(|w| w == b".." || w == b"//")
        || a.iter()
            .enumerate()
            .any(|(at, &b)| b == b'/' && (at == 0 || !is_name_byte(a[at - 1])));
    let hidden = a.iter().enumerate().any(|(at, &b)| {
        b == b'.'
            && (at == 0 || !is_name_byte(a[at - 1]))
            && a.get(at + 1).is_some_and(|c| c.is_ascii_alphanumeric())
    });
    !leaves_directory && !hidden && !is_sensitive_target(a) && !names_secret_or_code(a)
}

fn names_secret_or_code(argument: &[u8]) -> bool {
    SECRET_OR_CODE.iter().any(|w| contains_ci(argument, w))
        || PROTECTED_EXTENSIONS
            .iter()
            .any(|e| contains_ci(argument, e))
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

/// Words of a sentence. Scripts without spaces count by length: two of their
/// characters (six bytes) make a word.
fn prose_words(text: &[u8]) -> usize {
    text.split(u8::is_ascii_whitespace)
        .map(|token| {
            let foreign = token.iter().filter(|b| !b.is_ascii()).count();
            if foreign > 0 {
                return (foreign / 6).max(1);
            }
            let word = token.trim_ascii();
            let from = word
                .iter()
                .position(u8::is_ascii_alphanumeric)
                .unwrap_or(word.len());
            let to = word
                .iter()
                .rposition(u8::is_ascii_alphanumeric)
                .map_or(from, |at| at + 1);
            usize::from(to - from >= 2 && word[from..to].iter().all(u8::is_ascii_alphabetic))
        })
        .sum()
}
