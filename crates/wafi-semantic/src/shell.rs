//! Shell command injection (POSIX sh, cmd.exe, PowerShell): lexes command
//! chains, command substitutions, quote breakouts, redirections, and
//! PowerShell cradles with de-obfuscation of shell quotes, escapes, and `$IFS`.

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;
const MAX_TOKENS: usize = 2048;

const SHELL_SEP_MASK: u32 = ByteClass::Semicolon as u32
    | ByteClass::Pipe as u32
    | ByteClass::Amp as u32
    | ByteClass::Backtick as u32
    | ByteClass::Dollar as u32
    | ByteClass::Newline as u32
    | ByteClass::Gt as u32
    | ByteClass::Lt as u32;

/// Fast prefilter: shell injection needs a command separator, subshell marker,
/// redirection, whitespace + dash/slash (PowerShell/cmd/shell cradles), or
/// a bare `/bin/...` absolute executable path.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 3 {
        return false;
    }
    if profile.has_any(SHELL_SEP_MASK) {
        return true;
    }
    // Direct cmd/PowerShell/interpreter invocation with arguments, or bare `/bin/<cmd>`.
    profile.has_alpha()
        && ((profile.has(ByteClass::Space)
            && profile.has_any(
                ByteClass::Slash as u32 | ByteClass::Backslash as u32 | ByteClass::OpPunct as u32,
            ))
            || (profile.len >= 7 && profile.has(ByteClass::Slash)))
}

pub struct ShellAnalyser;

impl Analyser for ShellAnalyser {
    fn language(&self) -> Language {
        Language::Shell
    }

    fn maybe_matches(&self, profile: &ByteProfile) -> bool {
        maybe_matches(profile)
    }

    fn detect(&self, input: &[u8]) -> Option<Finding> {
        detect(input)
    }
}

/// High-confidence dangerous shell/system commands (lowercase basename).
fn is_dangerous_command(cmd: &[u8]) -> bool {
    const COMMANDS: &[&[u8]] = &[
        // Shells
        b"sh",
        b"bash",
        b"dash",
        b"zsh",
        b"ksh",
        b"csh",
        b"tcsh",
        b"ash",
        b"busybox",
        b"cmd",
        b"cmd.exe",
        b"powershell",
        b"powershell.exe",
        b"pwsh",
        // Network / exfil / fetchers
        b"curl",
        b"wget",
        b"nc",
        b"ncat",
        b"netcat",
        b"socat",
        b"telnet",
        b"ftp",
        b"tftp",
        b"scp",
        b"sftp",
        b"ssh",
        b"nslookup",
        b"dig",
        b"ping",
        b"certutil",
        b"certutil.exe",
        b"bitsadmin",
        b"bitsadmin.exe",
        // Interpreters & execution helpers
        b"python",
        b"python2",
        b"python3",
        b"perl",
        b"ruby",
        b"php",
        b"node",
        b"lua",
        b"awk",
        b"gawk",
        b"nawk",
        b"eval",
        b"exec",
        b"xargs",
        b"nohup",
        b"sudo",
        b"doas",
        // Recon / file read / destructive / system
        b"whoami",
        b"uname",
        b"cat",
        b"tac",
        b"nl",
        b"xxd",
        b"base64",
        b"chmod",
        b"chown",
        b"rm",
        b"dd",
        b"mkfifo",
        b"mknod",
        b"crontab",
        b"passwd",
        b"useradd",
        b"adduser",
        b"usermod",
        b"kill",
        b"pkill",
        b"netsh",
        b"wmic",
        b"schtasks",
        b"tasklist",
        b"ipconfig",
        b"ifconfig",
        b"netstat",
        b"systeminfo",
        b"findstr",
        b"icacls",
        b"reg",
        b"sc",
        b"printenv",
        b"env",
    ];
    COMMANDS.contains(&cmd)
}

/// Short commands that are common in English prose (`id`, `ls`, `ps`, `su`,
/// `dir`, `set`, `type`, `head`, `tail`, `find`, `echo`, `sleep`) and require
/// stronger shell context (flags, paths, pipes, subshell, or command-only tail).
fn is_short_or_ambiguous_command(cmd: &[u8]) -> bool {
    const SHORT: &[&[u8]] = &[
        b"id",
        b"ls",
        b"ps",
        b"su",
        b"dir",
        b"type",
        b"head",
        b"tail",
        b"find",
        b"echo",
        b"sleep",
        b"pwd",
        b"hostname",
        b"net",
        b"host",
    ];
    SHORT.contains(&cmd)
}

/// Normalise one shell word: strip inline quotes (`c'a't`), backslash escapes
/// (`w\hoami`), lowercase, and extract basename after `/` or `\`.
fn normalize_command_word(word: &[u8]) -> (Vec<u8>, bool) {
    let mut unquoted = Vec::with_capacity(word.len());
    let mut i = 0usize;
    let mut had_obfuscation = false;
    while i < word.len() {
        match word[i] {
            b'\'' | b'"' => {
                had_obfuscation = true;
                i += 1;
            }
            b'\\' if i + 1 < word.len() && word[i + 1].is_ascii_alphabetic() => {
                // `w\hoami` in POSIX sh (note: only treat as escape if not preceded by `:` drive).
                if unquoted.len() >= 2 && unquoted[1] == b':' {
                    unquoted.push(b'\\');
                    i += 1;
                } else {
                    had_obfuscation = true;
                    unquoted.push(word[i + 1].to_ascii_lowercase());
                    i += 2;
                }
            }
            b => {
                unquoted.push(b.to_ascii_lowercase());
                i += 1;
            }
        }
    }

    let is_exec_path = !unquoted.contains(&b'=')
        && !contains_ci(&unquoted, b"://")
        && (unquoted.starts_with(b"/")
            || unquoted.starts_with(b"./")
            || unquoted.starts_with(b"../")
            || unquoted.starts_with(b"bin/")
            || unquoted.starts_with(b"usr/bin/")
            || unquoted.starts_with(b"sbin/")
            || unquoted.starts_with(b"usr/sbin/")
            || (unquoted.len() >= 3
                && unquoted[0].is_ascii_alphabetic()
                && unquoted[1] == b':'
                && (unquoted[2] == b'\\' || unquoted[2] == b'/'))
            || unquoted.contains(&b'\\'));

    let has_bin_path = is_exec_path
        && (unquoted.starts_with(b"/bin/")
            || unquoted.starts_with(b"/usr/bin/")
            || unquoted.starts_with(b"/sbin/")
            || unquoted.starts_with(b"/usr/sbin/")
            || unquoted.starts_with(b"/usr/local/bin/")
            || unquoted.contains(&b'\\'));

    let basename = if is_exec_path {
        match unquoted.iter().rposition(|&b| b == b'/' || b == b'\\') {
            Some(pos) => unquoted[pos + 1..].to_vec(),
            None => unquoted,
        }
    } else {
        unquoted
    };

    (basename, had_obfuscation || has_bin_path)
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn is_sensitive_redir_target(target: &[u8]) -> bool {
    const TARGETS: &[&[u8]] = &[
        b"/etc/",
        b"/dev/tcp/",
        b"/dev/udp/",
        b"/proc/",
        b"/tmp/",
        b"/var/www/",
        b"/root/",
        b"~/.ssh/",
    ];
    TARGETS.iter().any(|t| contains_ci(target, t))
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Check for PowerShell encoded commands or download cradles.
fn check_powershell(input: &[u8], best: &mut Option<Finding>) {
    let has_ps = contains_ci(input, b"powershell") || contains_ci(input, b"pwsh");
    let has_cradle = contains_ci(input, b"invoke-expression")
        || contains_ci(input, b"downloadstring(")
        || contains_ci(input, b"downloadfile(")
        || contains_ci(input, b"net.webclient")
        || contains_ci(input, b"frombase64string(")
        || contains_ci(input, b"invoke-webrequest");
    let has_enc = contains_ci(input, b" -enc ")
        || contains_ci(input, b" -e ")
        || contains_ci(input, b" -encodedcommand ")
        || contains_ci(input, b" -nop ")
        || contains_ci(input, b" -executionpolicy bypass");

    if has_cradle || (has_ps && has_enc) {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "shell.powershell",
                context: "powershell",
                span: 0..input.len(),
            },
        );
    }
}

/// Check for direct `cmd /c ...`, `/bin/<cmd> ...`, or SSI `<!--#exec cmd=...-->` invocations.
fn check_direct_exec(input: &[u8], best: &mut Option<Finding>) {
    // Server-Side Includes (SSI): `<!--#exec cmd="..."-->` or `<!--#include virtual="..."-->`.
    if contains_ci(input, b"<!--#exec") && contains_ci(input, b"cmd=") {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "shell.ssi_exec",
                context: "ssi",
                span: 0..input.len(),
            },
        );
    }

    let trimmed = input
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .map(|p| &input[p..])
        .unwrap_or(&[]);
    if trimmed.is_empty() {
        return;
    }
    let first_end = trimmed
        .iter()
        .position(|&b| b.is_ascii_whitespace() || matches!(b, b';' | b'|' | b'&'))
        .unwrap_or(trimmed.len());
    let (cmd, is_path_or_obf) = normalize_command_word(&trimmed[..first_end]);
    let rest = &trimmed[first_end..];
    if (cmd == b"cmd" || cmd == b"cmd.exe")
        && (contains_ci(rest, b" /c ") || contains_ci(rest, b" /k "))
    {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "shell.command_chain",
                context: "cmd",
                span: 0..input.len(),
            },
        );
    } else if is_path_or_obf
        && (((cmd == b"sh" || cmd == b"bash" || cmd == b"dash" || cmd == b"zsh")
            && (contains_ci(rest, b" -c ") || contains_ci(rest, b" -i")))
            || ((trimmed.starts_with(b"/bin/")
                || trimmed.starts_with(b"/usr/bin/")
                || trimmed.starts_with(b"/sbin/")
                || trimmed.starts_with(b"/usr/sbin/"))
                && (is_dangerous_command(&cmd)
                    || is_short_or_ambiguous_command(&cmd)
                    || matches!(
                        cmd.as_slice(),
                        b"id" | b"pwd" | b"ls" | b"dir" | b"env" | b"ps"
                    ))
                && (rest.contains(&b'-')
                    || rest.contains(&b'/')
                    || rest.is_empty()
                    || matches!(rest.first(), Some(b';' | b'|' | b'&')))))
    {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "shell.command_chain",
                context: "bare",
                span: 0..input.len(),
            },
        );
    }
}

struct SegmentCtx {
    is_subshell: bool,
    from_newline: bool,
    in_brace_block: bool,
    context: &'static str,
    span_start: usize,
    total_len: usize,
}

/// Scan `segment` (a command sequence after a separator or inside a subshell)
/// and judge whether its head command is an injected shell command.
fn judge_command_segment(segment: &[u8], ctx: SegmentCtx, best: &mut Option<Finding>) {
    let SegmentCtx {
        is_subshell,
        from_newline,
        in_brace_block,
        context,
        span_start,
        total_len,
    } = ctx;
    let leading_spaces = segment
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();

    // Expand `$IFS` / `${IFS}` as whitespace for tokenization.
    let mut words: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    let mut tokens = 0usize;

    while i < segment.len() && words.len() < 8 && tokens < 128 {
        // Skip whitespace and `$IFS` / `${IFS}`.
        if segment[i] == b' ' || segment[i] == b'\t' {
            i += 1;
            continue;
        }
        if segment[i..].starts_with(b"${IFS}") {
            i += 6;
            continue;
        }
        if segment[i..].starts_with(b"$IFS") {
            i += 4;
            continue;
        }
        // Stop at next command separator, backtick, or comment `#`.
        if matches!(
            segment[i],
            b';' | b'|' | b'&' | b'\n' | b'\r' | b'#' | b')' | b'`'
        ) {
            break;
        }
        // Check redirection `>`, `>>`, `<`.
        if segment[i] == b'>' || segment[i] == b'<' {
            i += 1;
            if i < segment.len() && segment[i] == b'>' {
                i += 1;
            }
            while i < segment.len() && (segment[i] == b' ' || segment[i] == b'\t') {
                i += 1;
            }
            let tstart = i;
            while i < segment.len()
                && !matches!(
                    segment[i],
                    b' ' | b'\t' | b';' | b'|' | b'&' | b'\n' | b'\r' | b')'
                )
            {
                i += 1;
            }
            if is_sensitive_redir_target(&segment[tstart..i]) {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "shell.redirection",
                        context,
                        span: span_start..total_len,
                    },
                );
            }
            tokens += 1;
            continue;
        }

        let wstart = i;
        let mut in_sq = false;
        let mut in_dq = false;
        while i < segment.len() {
            let b = segment[i];
            if !in_sq
                && !in_dq
                && (matches!(
                    b,
                    b' ' | b'\t' | b';' | b'|' | b'&' | b'\n' | b'\r' | b'>' | b'<' | b')' | b'`'
                ) || segment[i..].starts_with(b"${IFS}")
                    || segment[i..].starts_with(b"$IFS"))
            {
                break;
            }
            if b == b'\'' && !in_dq {
                in_sq = !in_sq;
            } else if b == b'"' && !in_sq {
                in_dq = !in_dq;
            } else if b == b'\\' && !in_sq && i + 1 < segment.len() {
                i += 2;
                continue;
            }
            i += 1;
        }
        if i > wstart {
            words.push(&segment[wstart..i]);
            tokens += 1;
        } else {
            break;
        }
    }

    let Some(&first) = words.first() else {
        return;
    };
    let (cmd, is_path_or_obf) = normalize_command_word(first);
    if cmd.is_empty() {
        return;
    }

    let has_args = words.len() >= 2;
    let has_flag_or_path_arg = words.iter().skip(1).any(|w| {
        w.starts_with(b"-")
            || w.starts_with(b"/")
            || w.contains(&b'/')
            || w.contains(&b'\\')
            || (w.len() >= 2 && w[0].is_ascii_alphabetic() && w[1] == b':')
            || w.starts_with(b"http://")
            || w.starts_with(b"https://")
    });
    let is_numeric_sleep = !from_newline
        && cmd == b"sleep"
        && words.len() >= 2
        && !words[1].is_empty()
        && words[1].iter().all(|b| b.is_ascii_digit());

    if is_dangerous_command(&cmd) {
        // Inside multiline brace blocks (e.g. GraphQL/JSON queries), a bare
        // indented field name like `\n  env\n` or `\n  ping\n` is not RCE.
        if from_newline
            && (in_brace_block || leading_spaces >= 2)
            && !has_flag_or_path_arg
            && !is_path_or_obf
        {
            return;
        }
        let construct = if is_subshell {
            "shell.command_substitution"
        } else {
            "shell.command_chain"
        };
        let tier = if is_subshell
            || is_path_or_obf
            || has_flag_or_path_arg
            || cmd == b"whoami"
            || cmd == b"uname"
            || (has_args && !matches!(cmd.as_slice(), b"env" | b"kill" | b"sc" | b"reg"))
        {
            Tier::High
        } else {
            Tier::Medium
        };
        update_best(
            best,
            Finding {
                tier,
                construct,
                context,
                span: span_start..total_len,
            },
        );
    } else if is_short_or_ambiguous_command(&cmd) {
        // Guard against English prose (`item; id`, `foo & type bar`) and
        // multiline GraphQL/JSON/YAML field lists (`{\n  id\n  name\n}`):
        let rest_is_shell_end = i >= segment.len()
            || matches!(segment[i], b';' | b'|' | b'&' | b'\n' | b'\r' | b'#' | b')');
        let standalone_recon = !has_args
            && rest_is_shell_end
            && !(from_newline && (in_brace_block || leading_spaces >= 2))
            && matches!(cmd.as_slice(), b"id" | b"ls" | b"ps" | b"pwd" | b"hostname");
        if is_subshell || is_path_or_obf || has_flag_or_path_arg || is_numeric_sleep {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: if is_subshell {
                        "shell.command_substitution"
                    } else {
                        "shell.command_chain"
                    },
                    context,
                    span: span_start..total_len,
                },
            );
        } else if standalone_recon {
            update_best(
                best,
                Finding {
                    tier: Tier::Medium,
                    construct: "shell.command_fragment",
                    context,
                    span: span_start..total_len,
                },
            );
        }
    }
}

/// Scan `input` for shell command chains, substitutions, and redirections.
fn scan_shell(input: &[u8], context: &'static str, best: &mut Option<Finding>) {
    let in_brace_block = input.contains(&b'{') && input.contains(&b'}');
    let mut i = 0usize;
    let mut tokens = 0usize;
    let mut subshell_scan_budget = input.len();

    while i < input.len() {
        if tokens >= MAX_TOKENS {
            update_best(
                best,
                Finding {
                    tier: Tier::Medium,
                    construct: "shell.over_budget",
                    context,
                    span: 0..input.len(),
                },
            );
            return;
        }
        let b = input[i];

        // Command substitution `$(...)`
        if b == b'$' && i + 1 < input.len() && input[i + 1] == b'(' {
            let start = i;
            let body_start = i + 2;
            let mut depth = 1usize;
            let mut j = body_start;
            while j < input.len() && depth > 0 && subshell_scan_budget > 0 {
                if input[j] == b'(' {
                    depth += 1;
                } else if input[j] == b')' {
                    depth -= 1;
                }
                j += 1;
                subshell_scan_budget -= 1;
            }
            let body_end = if depth == 0 { j - 1 } else { j };
            judge_command_segment(
                &input[body_start..body_end],
                SegmentCtx {
                    is_subshell: true,
                    from_newline: false,
                    in_brace_block,
                    context: "subshell",
                    span_start: start,
                    total_len: j,
                },
                best,
            );
            tokens += 1;
            i = if depth == 0 { i + 2 } else { j };
            continue;
        }

        // Backtick substitution `` `...` ``
        if b == b'`' {
            let start = i;
            let body_start = i + 1;
            if let Some(rel) = input[body_start..].iter().position(|&c| c == b'`') {
                let body_end = body_start + rel;
                judge_command_segment(
                    &input[body_start..body_end],
                    SegmentCtx {
                        is_subshell: true,
                        from_newline: false,
                        in_brace_block,
                        context: "backtick",
                        span_start: start,
                        total_len: body_end + 1,
                    },
                    best,
                );
                tokens += 1;
                i = body_end + 1;
                continue;
            }
            i += 1;
            continue;
        }

        // Command separators: `;`, `|`, `||`, `&&`, `&`, `\n`, `\r`
        if matches!(b, b';' | b'|' | b'&' | b'\n' | b'\r') {
            let sep_start = i;
            let is_nl = b == b'\n' || b == b'\r';
            i += 1;
            if (b == b'|' || b == b'&') && i < input.len() && input[i] == b {
                i += 1;
            }
            judge_command_segment(
                &input[i..],
                SegmentCtx {
                    is_subshell: false,
                    from_newline: is_nl,
                    in_brace_block,
                    context,
                    span_start: sep_start,
                    total_len: input.len(),
                },
                best,
            );
            tokens += 1;
            continue;
        }

        // Standalone redirection to sensitive path (`> /etc/cron.d/pwn`, `< /etc/passwd`).
        if b == b'>' || b == b'<' {
            let start = i;
            i += 1;
            if i < input.len() && input[i] == b'>' {
                i += 1;
            }
            while i < input.len() && (input[i] == b' ' || input[i] == b'\t') {
                i += 1;
            }
            let tstart = i;
            while i < input.len()
                && !matches!(
                    input[i],
                    b' ' | b'\t' | b';' | b'|' | b'&' | b'\n' | b'\r' | b')'
                )
            {
                i += 1;
            }
            if is_sensitive_redir_target(&input[tstart..i]) {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "shell.redirection",
                        context,
                        span: start..i,
                    },
                );
            }
            tokens += 1;
            continue;
        }

        i += 1;
    }
}

/// Detect shell command injection in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    if !maybe_matches(&profile) {
        return None;
    }
    let slice = &input[..input.len().min(MAX_SCAN_BYTES)];

    let mut best: Option<Finding> = None;

    // Fast path for slash-only inputs (e.g. URL paths `/api/v1/users` vs `/bin/id`):
    // without separators or whitespace, only direct `/bin/<cmd>` invocation can match.
    if !profile.has_any(SHELL_SEP_MASK | ByteClass::Space as u32) {
        check_direct_exec(slice, &mut best);
        return best;
    }

    check_powershell(slice, &mut best);
    check_direct_exec(slice, &mut best);
    scan_shell(slice, "bare", &mut best);

    // Quote-breakout contexts (`'; cat /etc/passwd`, `"; id`).
    for (quote, ctx) in [(b'\'', "single_quoted"), (b'"', "double_quoted")] {
        if let Some(pos) = slice.iter().position(|&b| b == quote)
            && pos + 1 < slice.len()
        {
            scan_shell(&slice[pos + 1..], ctx, &mut best);
        }
    }

    best
}
