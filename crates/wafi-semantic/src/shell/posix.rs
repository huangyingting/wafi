//! POSIX `sh` syntax view of a value: where a simple command can start, and
//! which commands no shell would run because of a syntax error after them.
//!
//! The command parser (`parser.rs`) is deliberately permissive: it reads
//! `sh`, `cmd.exe` and PowerShell at once, so it splits words at `{`, `}`,
//! `(` and `)` anywhere. That finds obfuscated payloads, but it also finds
//! "commands" in high-entropy blobs (`|{id>i}~T`, `5|dd uej/:"i"f^M"("}*|`)
//! that `sh` would never run: bash and dash parse a whole line before
//! running any of it (`echo a; )` prints nothing), so an injected command
//! runs only if the rest of its line parses (#163).
//!
//! What the view does not hold against a command, because the value may be
//! one piece of a larger document or command line:
//! - anything before it: after a syntax error the scan restarts as if the
//!   value began there, so only errors *after* a command (on its line) count;
//! - anything still open at the end (a quote, `(`, `{`, `$(`, a backtick),
//!   which the application's suffix may close; an unclosed `${` or `$((`
//!   is read as plain text, and a here-document's body as commands;
//! - a `)` or `}` with no opener (`(ping 1;id)`), which closes a group the
//!   application opened (only a separator or redirection may follow it);
//! - empty commands (`a; ;b`), common in values spliced into a list;
//! - the text around a command substitution: `` `...` `` and `$(...)` also
//!   run inside PHP, Ruby or Perl code, so each body is read on its own
//!   (and so is the text of `${...}` and `$((...))`, which may hold one).
//!
//! A `(` after a word, a closed group or a redirection operator, and a
//! blank (`notes (rev 3)`, `f(x) (rev 3)`, `> (rev 3)`), is such an error,
//! but not one `sh` alone reads: PowerShell evaluates `(...)` in an argument as
//! an expression, so the command inside it runs there. The view records
//! these groups ([`PosixView::in_word_group`]) for the analyser to judge
//! their commands as PowerShell would.
//!
//! One linear pass per body with an explicit stack (no recursion); bodies are
//! queued and scanned once each, up to [`MAX_DEPTH`] levels.

use std::ops::Range;

const MAX_DEPTH: usize = super::lexer::MAX_SUBSHELL_DEPTH;
const MAX_FRAMES: usize = 256;

/// The POSIX reading of one value.
#[derive(Debug, Default)]
pub(crate) struct PosixView {
    /// Offsets where a simple command starts (its first word or redirection),
    /// with the body they are in (its start offset), sorted.
    starts: Vec<(usize, usize)>,
    /// Commands starting in these ranges of a body have a syntax error later
    /// on their line. Sorted and merged per body so lookups are O(log N).
    dead: Vec<(Range<usize>, usize)>,
    /// The bodies read: the value and each substitution body.
    bodies: Vec<Range<usize>>,
    /// Sorted disjoint `(offset, innermost_body_start)` segments derived from
    /// `bodies` so `parses_at` runs in O(log N).
    innermost: Vec<(usize, usize)>,
    /// `( ... )` groups opened after a word and a blank, from the `(` to
    /// its `)` (or the end of the body), with their body. Disjoint per
    /// body, sorted by `(body, start)`.
    word_groups: Vec<(Range<usize>, usize)>,
}

impl PosixView {
    fn is_dead(&self, body: usize, pos: usize) -> bool {
        // `dead` is sorted by `(body, start)` with non-overlapping ranges per body.
        let idx = self
            .dead
            .partition_point(|(r, b)| (*b, r.start) <= (body, pos));
        idx > 0 && {
            let (ref r, b) = self.dead[idx - 1];
            b == body && pos < r.end
        }
    }

    /// Whether a command starting at `pos` would be run by `sh`.
    pub(crate) fn runs_command_at(&self, pos: usize) -> bool {
        let first = self.starts.partition_point(|&(p, _)| p < pos);
        self.starts[first..]
            .iter()
            .take_while(|&&(p, _)| p == pos)
            .any(|&(_, body)| !self.is_dead(body, pos))
    }

    /// Whether every command start at `pos` that `sh` would run is inside a
    /// group opened after a word (`notes (rev 3)`): no POSIX shell runs it
    /// (bash: "syntax error near unexpected token `('"), only PowerShell,
    /// which reads the group as an argument expression.
    pub(crate) fn in_word_group(&self, pos: usize) -> bool {
        let first = self.starts.partition_point(|&(p, _)| p < pos);
        let mut runs = self.starts[first..]
            .iter()
            .take_while(|&&(p, _)| p == pos)
            .filter(|&&(_, body)| !self.is_dead(body, pos))
            .peekable();
        runs.peek().is_some()
            && runs.all(|&(_, body)| {
                let idx = self
                    .word_groups
                    .partition_point(|(r, b)| (*b, r.start) <= (body, pos));
                idx > 0 && {
                    let (ref r, b) = self.word_groups[idx - 1];
                    b == body && pos < r.end
                }
            })
    }

    /// Whether the line holding `pos` parses, read in the innermost body
    /// that holds it, whichever command the shell finds there. A
    /// redirection acts for whatever word starts its simple command
    /// (`NOISE{}?: >/etc/x` still writes the file).
    pub(crate) fn parses_at(&self, pos: usize) -> bool {
        let idx = self.innermost.partition_point(|&(off, _)| off <= pos);
        let body = if idx > 0 {
            self.innermost[idx - 1].1
        } else {
            0
        };
        !self.is_dead(body, pos)
    }
}

/// Commands of the analyser's lists (`mod.rs`) that a stock Windows does
/// not have: neither a PowerShell alias nor a program Windows installs
/// (`cat`, `rm`, `curl`, `tar`, `ssh`, `ping` are; `rev`, `sed`, `grep` are
/// not). Where only PowerShell would run a command (a group opened after a
/// word, `notes (rev 3)`), these run nowhere.
pub(super) fn is_posix_only(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        b"sh"
            | b"dash"
            | b"zsh"
            | b"ksh"
            | b"csh"
            | b"tcsh"
            | b"ash"
            | b"busybox"
            | b"nc"
            | b"ncat"
            | b"netcat"
            | b"socat"
            | b"dig"
            | b"tcpdump"
            | b"nmap"
            | b"mail"
            | b"sendmail"
            | b"awk"
            | b"gawk"
            | b"nawk"
            | b"xterm"
            | b"stdbuf"
            | b"nsenter"
            | b"chroot"
            | b"xargs"
            | b"nohup"
            | b"doas"
            | b"uname"
            | b"tac"
            | b"nl"
            | b"xxd"
            | b"base64"
            | b"chmod"
            | b"chown"
            | b"dd"
            | b"touch"
            | b"grep"
            | b"sed"
            | b"rev"
            | b"strings"
            | b"mkfifo"
            | b"mknod"
            | b"crontab"
            | b"passwd"
            | b"useradd"
            | b"adduser"
            | b"usermod"
            | b"pkill"
            | b"id"
            | b"env"
            | b"head"
            | b"tail"
            | b"less"
            | b"ifconfig"
            | b"export"
            | b"printenv"
            | b"who"
            | b"tr"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Start of the value (or after a syntax error): the application's
    /// words may precede it.
    Initial,
    /// After `;`, `&`, a newline, `(` or `{`: a command may start.
    CmdStart,
    /// After `|`, `&&`, `||` or `!`: a command must follow.
    CmdRequired,
    /// Inside a simple command.
    InSimple,
    /// After `)` or `}` closing a group: only redirections or separators.
    AfterClose,
    /// After a redirection operator: a word must follow.
    RedirTarget,
    /// Before a `case` pattern's `)`: words are patterns, not commands.
    CasePattern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Frame {
    /// The body itself.
    Top,
    /// `( ... )`.
    Paren,
    /// `{ ...; }`.
    Brace,
    /// `<( ... )` / `>( ... )`, a word.
    ProcSubst,
    /// `"..."`.
    Dquote,
}

/// Parse `src` as POSIX `sh` (bash, dash), or with `zsh`'s braces: there
/// `{` opens a group in command position without a blank after it, and a
/// `}` that ends a word closes it (`;{id}` runs `id` in zsh only).
pub(crate) fn view(src: &[u8], zsh: bool) -> PosixView {
    let mut out = PosixView::default();
    let mut queue: Vec<(Range<usize>, usize)> = vec![(0..src.len(), 0)];
    while let Some((range, depth)) = queue.pop() {
        scan_body(src, range, depth, zsh, &mut queue, &mut out);
    }
    out.starts.sort_unstable();
    out.starts.dedup();
    out.word_groups
        .sort_unstable_by_key(|(r, b)| (*b, r.start, r.end));
    // Sort and coalesce dead intervals per body for O(log N) queries.
    out.dead.sort_unstable_by_key(|(r, b)| (*b, r.start, r.end));
    let mut merged: Vec<(Range<usize>, usize)> = Vec::with_capacity(out.dead.len());
    for (r, b) in out.dead.drain(..) {
        if r.is_empty() {
            continue;
        }
        if let Some((last_r, last_b)) = merged.last_mut()
            && *last_b == b
            && r.start <= last_r.end
        {
            if r.end > last_r.end {
                last_r.end = r.end;
            }
        } else {
            merged.push((r, b));
        }
    }
    out.dead = merged;
    // Build sorted disjoint `(offset, innermost_body_start)` map for O(log N) `parses_at`.
    let mut events: Vec<(usize, bool, usize)> = Vec::with_capacity(out.bodies.len() * 2);
    for r in &out.bodies {
        if !r.is_empty() {
            events.push((r.start, true, r.start));
            events.push((r.end, false, r.start));
        }
    }
    // End events (false) sort before start events (true) at the same offset.
    events.sort_unstable_by_key(|&(pos, is_start, body)| (pos, is_start, body));
    let mut active: Vec<usize> = Vec::new();
    let mut idx = 0usize;
    while idx < events.len() {
        let pos = events[idx].0;
        while idx < events.len() && events[idx].0 == pos {
            let (_, is_start, body) = events[idx];
            if is_start {
                active.push(body);
            } else if let Some(k) = active.iter().rposition(|&b| b == body) {
                active.swap_remove(k);
            }
            idx += 1;
        }
        let inner = active.iter().copied().max().unwrap_or(0);
        if out.innermost.last().is_none_or(|&(_, prev)| prev != inner) {
            out.innermost.push((pos, inner));
        }
    }
    out
}

#[inline]
fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

#[inline]
fn is_meta(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>'
    )
}

/// Whether the reserved word `word` is at `i`: the whole word, starting
/// a word.
fn word_at(src: &[u8], start: usize, i: usize, end: usize, word: &[u8]) -> bool {
    (i == start || is_meta(src[i - 1]))
        && src[i..end].starts_with(word)
        && src[..end].get(i + word.len()).is_none_or(|&c| is_meta(c))
}

/// Whether a word at `i` is in command position (`case` and `esac` are
/// reserved words only there).
fn command_position(src: &[u8], start: usize, i: usize) -> bool {
    let mut k = i;
    while k > start && is_blank(src[k - 1]) {
        k -= 1;
    }
    k == start || matches!(src[k - 1], b';' | b'&' | b'|' | b'(' | b'\n' | b'\r' | b'{')
}

/// End of a single-quoted string whose opening quote is at `i - 1`.
fn skip_single(src: &[u8], mut i: usize, end: usize) -> Option<usize> {
    while i < end {
        if src[i] == b'\'' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// End of a backtick substitution whose opening backtick is at `i - 1`.
fn skip_backtick(src: &[u8], mut i: usize, end: usize) -> Option<usize> {
    while i < end {
        match src[i] {
            b'\\' => i += 2,
            b'`' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// End of a `$(...)` body starting at `i` (after the `(`), honouring quotes
/// and nested parentheses.
fn skip_dollar(src: &[u8], mut i: usize, end: usize) -> Option<usize> {
    let start = i;
    let mut depth = 1usize;
    // `$(case x in x) id;; esac)`: a pattern's `)` does not close the body.
    let (mut cases, mut wait_in, mut in_pattern) = (0usize, false, false);
    while i < end {
        match src[i] {
            b'c' if word_at(src, start, i, end, b"case") && command_position(src, start, i) => {
                cases += 1;
                wait_in = true;
                i += 3;
            }
            b'i' if wait_in && word_at(src, start, i, end, b"in") => {
                wait_in = false;
                in_pattern = true;
                i += 1;
            }
            b'e' if cases > 0
                && word_at(src, start, i, end, b"esac")
                && (in_pattern || command_position(src, start, i)) =>
            {
                cases -= 1;
                in_pattern = false;
                i += 3;
            }
            b';' if cases > 0 && matches!(src.get(i + 1), Some(b';' | b'&')) => {
                in_pattern = true;
                i += 1;
            }
            b'(' | b')' if in_pattern => in_pattern = src[i] == b'(',
            b'\\' => i += 1,
            b'\'' => i = skip_single(src, i + 1, end)? - 1,
            b'"' => {
                i += 1;
                while i < end && src[i] != b'"' {
                    if src[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// End of `${...}` or `$((...))` starting at `i` (after the opener), with
/// `open`/`close` nesting.
fn skip_nested(
    src: &[u8],
    mut i: usize,
    end: usize,
    open: u8,
    close: u8,
    mut depth: usize,
) -> Option<usize> {
    while i < end {
        let b = src[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

/// Where a substitution starting at `i` (`$(`, `$((`, `${` or a backtick)
/// ends, queueing a command body on the way. `None`: the rest of the body
/// is inside it (unclosed; the rest was queued as its body).
fn skip_substitution(
    src: &[u8],
    i: usize,
    end: usize,
    depth: usize,
    queue: &mut Vec<(Range<usize>, usize)>,
    unclosed: &mut Unclosed,
) -> Option<usize> {
    let mut body = |range: Range<usize>| {
        if depth < MAX_DEPTH && !range.is_empty() {
            queue.push((range, depth + 1));
        }
    };
    if src[i] == b'`' {
        let e = skip_backtick(src, i + 1, end);
        body(i + 1..e.map_or(end, |e| e - 1));
        return e;
    }
    // An unclosed `$((` or `${` is read as plain text (a closer may come
    // from the application), and so is every later one: once a scan to the
    // end has failed, another would only repeat it (quadratic).
    match src.get(i + 1) {
        Some(b'(') if src.get(i + 2) == Some(&b'(') => {
            if unclosed.arith {
                return Some(i + 3);
            }
            let e = skip_nested(src, i + 3, end, b'(', b')', 2);
            unclosed.arith = e.is_none();
            // Substitutions inside an expansion run too (`$((1+$(id)))`):
            // its text is read as a body of its own.
            if let Some(e) = e {
                body(i + 3..e - 2);
            }
            Some(e.unwrap_or(i + 3))
        }
        Some(b'(') => {
            let e = skip_dollar(src, i + 2, end);
            body(i + 2..e.map_or(end, |e| e - 1));
            e
        }
        Some(b'{') => {
            if unclosed.param {
                return Some(i + 2);
            }
            let e = skip_nested(src, i + 2, end, b'{', b'}', 1);
            unclosed.param = e.is_none();
            if let Some(e) = e {
                body(i + 2..e - 1);
            }
            Some(e.unwrap_or(i + 2))
        }
        _ => Some(i + 1),
    }
}

/// `$((` and `${` openers found unclosed in a body.
#[derive(Default)]
struct Unclosed {
    arith: bool,
    param: bool,
}

fn scan_body(
    src: &[u8],
    range: Range<usize>,
    depth: usize,
    zsh: bool,
    queue: &mut Vec<(Range<usize>, usize)>,
    out: &mut PosixView,
) {
    out.bodies.push(range.clone());
    let end = range.end;
    let body = range.start;
    let mut i = range.start;
    let mut stack: Vec<(Frame, State)> = Vec::new();
    let mut frame = Frame::Top;
    let mut state = State::Initial;
    let mut in_word = false;
    // State to resume after a redirection target word.
    let mut after_redir = State::InSimple;
    // Commands from here to an error are on the error's line.
    let mut seg_start = i;
    let mut unclosed = Unclosed::default();
    // Open `case` commands (the frame depth each is in), and whether the
    // last one still waits for its `in`.
    let mut cases: Vec<usize> = Vec::new();
    let mut wait_in = false;
    // Where the current simple command's first word starts, and the end of
    // the last group opened after a word (`notes (rev 3)`): one inside it is
    // part of it, so each byte is scanned for a group's end at most once.
    let mut simple_start = usize::MAX;
    let mut word_group_end = range.start;

    // A syntax error at `i`: the commands of its line before it never run.
    // Restart after it as if the value began there.
    macro_rules! error {
        () => {{
            out.dead.push((seg_start..i + 1, body));
            i += 1;
            seg_start = i;
            stack.clear();
            cases.clear();
            wait_in = false;
            frame = Frame::Top;
            state = State::Initial;
            in_word = false;
            continue;
        }};
    }

    // A `(` at `i` that opens a group only PowerShell runs (a syntax error
    // in `sh`): recorded to its `)`, unless inside the last one recorded.
    macro_rules! word_group {
        () => {{
            if i >= word_group_end {
                word_group_end = skip_dollar(src, i + 1, end).unwrap_or(end);
                out.word_groups.push((i..word_group_end, body));
            }
        }};
    }

    // A word (or the start of one) at `i`.
    macro_rules! word_start {
        () => {{
            if !in_word {
                match state {
                    State::Initial | State::CmdStart | State::CmdRequired => {
                        out.starts.push((i, body));
                        simple_start = i;
                        // `${IFS}cat`: the shell splits the leading `$IFS` away.
                        let mut k = i;
                        while let Some(len) = super::lexer::match_ifs_sep(src, k) {
                            k += len;
                        }
                        if k != i {
                            out.starts.push((k, body));
                        }
                        state = State::InSimple;
                    }
                    State::RedirTarget => state = after_redir,
                    State::AfterClose => error!(),
                    State::InSimple | State::CasePattern => {}
                }
            }
            in_word = true;
        }};
    }

    while i < end {
        let b = src[i];
        if frame == Frame::Dquote {
            match b {
                b'"' => {
                    (frame, state) = stack.pop().unwrap_or((Frame::Top, State::InSimple));
                    i += 1;
                }
                b'\\' => i += 2,
                b'`' | b'$' => match skip_substitution(src, i, end, depth, queue, &mut unclosed) {
                    Some(e) => i = e,
                    None => return,
                },
                _ => i += 1,
            }
            continue;
        }
        match b {
            b' ' | b'\t' => {
                in_word = false;
                i += 1;
            }
            b'\n' | b'\r' => {
                in_word = false;
                if state == State::RedirTarget {
                    error!();
                }
                if matches!(state, State::InSimple | State::AfterClose | State::Initial) {
                    state = State::CmdStart;
                }
                i += 1;
                if frame == Frame::Top && stack.is_empty() {
                    seg_start = i;
                }
            }
            b'#' if !in_word => {
                while i < end && src[i] != b'\n' && src[i] != b'\r' {
                    i += 1;
                }
            }
            b'&' if src.get(i + 1) == Some(&b'>') => {
                // `&>file` / `&>>file`.
                if state == State::RedirTarget {
                    error!();
                }
                if matches!(state, State::Initial | State::CmdStart | State::CmdRequired) {
                    out.starts.push((i, body));
                    after_redir = State::InSimple;
                } else {
                    after_redir = state;
                }
                state = State::RedirTarget;
                in_word = false;
                i += if src.get(i + 2) == Some(&b'>') { 3 } else { 2 };
            }
            b';' | b'&' | b'|' => {
                // An empty command (`a; ;b`, `a | ;b`) is a syntax error in
                // `sh` too, but values spliced into a list, and payloads
                // written for several contexts at once, have them.
                if state == State::RedirTarget {
                    error!();
                }
                in_word = false;
                // `a|b)`: alternative patterns.
                if b == b'|' && state == State::CasePattern {
                    i += 1;
                    continue;
                }
                let (len, required) = match (b, src.get(i + 1).copied()) {
                    // `;;`, `;&`, `;;&` end a `case` clause: a pattern follows.
                    (b';', Some(b';' | b'&')) if cases.last() == Some(&stack.len()) => {
                        state = State::CasePattern;
                        i += if src.get(i + 2) == Some(&b'&') { 3 } else { 2 };
                        continue;
                    }
                    (b';', Some(b';')) => (2, false),
                    (b'&', Some(b'&')) | (b'|', Some(b'|')) | (b'|', Some(b'&')) => (2, true),
                    (b'|', _) => (1, true),
                    _ => (1, false),
                };
                state = if required {
                    State::CmdRequired
                } else {
                    State::CmdStart
                };
                i += len;
            }
            b'(' => {
                let blank_before = i > range.start && is_blank(src[i - 1]);
                match state {
                    State::Initial
                        if {
                            let mut k = i + 1;
                            while k < end && is_blank(src[k]) {
                                k += 1;
                            }
                            src.get(k) == Some(&b')')
                        } =>
                    {
                        // `() { :;}; cmd`: a function definition whose name
                        // the application wrote (Shellshock).
                        while src[i] != b')' {
                            i += 1;
                        }
                        state = State::CmdStart;
                    }
                    State::Initial | State::CmdStart | State::CmdRequired => {
                        if stack.len() >= MAX_FRAMES {
                            return;
                        }
                        stack.push((frame, State::AfterClose));
                        frame = Frame::Paren;
                        state = State::CmdStart;
                    }
                    // `> (x)`: a blank ends the operator, so this is no
                    // process substitution but a group where a word must be.
                    State::RedirTarget if blank_before => {
                        word_group!();
                        error!();
                    }
                    State::RedirTarget => {
                        if stack.len() >= MAX_FRAMES {
                            return;
                        }
                        stack.push((frame, after_redir));
                        frame = Frame::ProcSubst;
                        state = State::CmdStart;
                    }
                    State::InSimple => {
                        // `name()` function definition; anything else is an error.
                        let mut k = i + 1;
                        while k < end && is_blank(src[k]) {
                            k += 1;
                        }
                        if in_word && src.get(k) == Some(&b')') {
                            state = State::CmdStart;
                            i = k;
                        } else {
                            // After a word and a blank, unless the word is a
                            // reserved word a compound command follows
                            // (`if (id)`), the group is PowerShell's alone.
                            if !in_word
                                && !matches!(
                                    src.get(simple_start..i).map(<[u8]>::trim_ascii_end),
                                    Some(
                                        b"if"
                                            | b"then"
                                            | b"else"
                                            | b"elif"
                                            | b"do"
                                            | b"while"
                                            | b"until"
                                            | b"time"
                                            | b"coproc"
                                    )
                                )
                            {
                                word_group!();
                            }
                            error!();
                        }
                    }
                    // After a closed group and a blank (`f(x) (rev 3)`), as
                    // after a word.
                    State::AfterClose => {
                        if blank_before {
                            word_group!();
                        }
                        error!()
                    }
                    // `(a|b) cmd;;`: a pattern list may open with `(`.
                    State::CasePattern => {}
                }
                in_word = false;
                i += 1;
            }
            b')' if state == State::CasePattern => {
                state = State::CmdStart;
                in_word = false;
                i += 1;
            }
            b')' => {
                match frame {
                    Frame::Paren | Frame::ProcSubst => {
                        if matches!(state, State::CmdRequired | State::RedirTarget) {
                            error!();
                        }
                        let closed = frame;
                        (frame, state) = stack.pop().unwrap_or((Frame::Top, State::InSimple));
                        // `<(...)` ends inside a word.
                        in_word = closed == Frame::ProcSubst;
                    }
                    // Closes a group the application opened (`(ping 1;id)`);
                    // only a separator or redirection may follow.
                    Frame::Top if !matches!(state, State::CmdRequired | State::RedirTarget) => {
                        state = State::AfterClose;
                        in_word = false;
                    }
                    _ => error!(),
                }
                i += 1;
            }
            b'<' | b'>' => {
                in_word = false;
                if state == State::RedirTarget {
                    // `cmd > >(wc)`: a redirection's target may be a process
                    // substitution (bash, ksh, zsh; `sh` is bash on many
                    // systems). Anything else after a redirection is an error.
                    if src.get(i + 1) == Some(&b'(') {
                        if stack.len() >= MAX_FRAMES {
                            return;
                        }
                        stack.push((frame, after_redir));
                        frame = Frame::ProcSubst;
                        state = State::CmdStart;
                        i += 2;
                        continue;
                    }
                    error!();
                }
                if matches!(state, State::Initial | State::CmdStart | State::CmdRequired) {
                    out.starts.push((i, body));
                    after_redir = State::InSimple;
                } else {
                    after_redir = state;
                }
                let rest = &src[i..end];
                if rest.starts_with(b"<<<") {
                    i += 3;
                } else if rest.starts_with(b"<<-") {
                    // A here-document's body lines are read as commands too:
                    // where it ends is not checked (lenient).
                    i += 3;
                } else if rest.starts_with(b"<<")
                    || rest.starts_with(b"<>")
                    || rest.starts_with(b"<&")
                    || rest.starts_with(b">>")
                    || rest.starts_with(b">&")
                    || rest.starts_with(b">|")
                {
                    i += 2;
                } else {
                    i += 1;
                }
                state = State::RedirTarget;
            }
            b'}' if zsh
                && in_word
                && frame == Frame::Brace
                && src.get(i + 1).is_none_or(|&c| is_meta(c)) =>
            {
                (frame, state) = stack.pop().unwrap_or((Frame::Top, State::InSimple));
                in_word = false;
                i += 1;
            }
            b'{' | b'}' | b'!'
                if !in_word
                    && !matches!(
                        state,
                        State::InSimple | State::RedirTarget | State::CasePattern
                    )
                    && (src.get(i + 1).is_none_or(|&c| is_meta(c))
                        || (zsh
                            && b == b'{'
                            && matches!(
                                state,
                                State::Initial | State::CmdStart | State::CmdRequired
                            ))) =>
            {
                // Reserved words `{`, `}`, `!` (whole words in command position).
                match b {
                    b'{' | b'!' if state == State::AfterClose => error!(),
                    b'{' => {
                        if stack.len() >= MAX_FRAMES {
                            return;
                        }
                        stack.push((frame, State::AfterClose));
                        frame = Frame::Brace;
                        state = State::CmdStart;
                    }
                    b'!' => {
                        // `! id`: the command parser keeps the `!` in the
                        // command's span, so the pipeline starts here too.
                        out.starts.push((i, body));
                        state = State::CmdRequired;
                    }
                    _ => {
                        if frame == Frame::Brace && state != State::CmdRequired {
                            (frame, state) = stack.pop().unwrap_or((Frame::Top, State::InSimple));
                        } else if frame == Frame::Top && state != State::CmdRequired {
                            state = State::AfterClose;
                        } else {
                            error!();
                        }
                    }
                }
                i += 1;
            }
            b'\'' => {
                word_start!();
                match skip_single(src, i + 1, end) {
                    Some(e) => i = e,
                    None => return,
                }
            }
            b'"' => {
                word_start!();
                if stack.len() >= MAX_FRAMES {
                    return;
                }
                stack.push((frame, state));
                frame = Frame::Dquote;
                i += 1;
            }
            b'`' | b'$' => {
                word_start!();
                match skip_substitution(src, i, end, depth, queue, &mut unclosed) {
                    Some(e) => i = e,
                    None => return,
                }
            }
            b'\\' => {
                if src.get(i + 1) == Some(&b'\n') {
                    i += 2;
                    continue;
                }
                word_start!();
                i += 2;
            }
            // `case WORD in PATTERN) LIST;; ... esac`.
            b'c' if !in_word
                && matches!(state, State::Initial | State::CmdStart | State::CmdRequired)
                && word_at(src, body, i, end, b"case") =>
            {
                if cases.len() >= MAX_FRAMES {
                    return;
                }
                cases.push(stack.len());
                wait_in = true;
                word_start!();
                i += 4;
            }
            b'i' if !in_word
                && wait_in
                && state == State::InSimple
                && word_at(src, body, i, end, b"in") =>
            {
                wait_in = false;
                state = State::CasePattern;
                i += 2;
            }
            b'e' if !in_word
                && matches!(
                    state,
                    State::Initial | State::CmdStart | State::CmdRequired | State::CasePattern
                )
                && cases.last() == Some(&stack.len())
                && word_at(src, body, i, end, b"esac") =>
            {
                cases.pop();
                state = State::AfterClose;
                i += 4;
            }
            _ => {
                word_start!();
                i += 1;
            }
        }
    }
    // A redirection with no target at the end is an error; anything else
    // still open may be closed by the application's suffix, except a zsh
    // brace group: it is read only when closed, as zsh would (`{id>i}~T`
    // never closes).
    let zsh_open_brace =
        zsh && (frame == Frame::Brace || stack.iter().any(|(f, _)| *f == Frame::Brace));
    if state == State::RedirTarget || zsh_open_brace {
        out.dead.push((seg_start..end, body));
    }
}
