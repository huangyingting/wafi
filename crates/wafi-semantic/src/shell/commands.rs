//! Command tables and the word predicates the judgement reads.

use super::lexer::Word;
use crate::profile::{contains_ci, find_byte, find_byte2};

/// High-confidence dangerous shell/system commands (lowercase basename).
pub(super) fn is_dangerous_command(cmd: &[u8]) -> bool {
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
pub(super) fn is_secondary_command(cmd: &[u8]) -> bool {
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
pub(super) fn requires_args_or_redir(cmd: &[u8]) -> bool {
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
pub(super) fn is_windows_command(cmd: &[u8]) -> bool {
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

pub(super) fn is_shell_interpreter(cmd: &[u8]) -> bool {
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
pub(super) fn needs_operands(cmd: &[u8]) -> bool {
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
pub(super) fn split_command_path(raw: &[u8]) -> (bool, bool, std::borrow::Cow<'_, [u8]>) {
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
pub(super) fn is_glob_bin_path(w: &Word) -> bool {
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
pub(super) fn has_script_ext_ci(target: &[u8], ext: &[u8]) -> bool {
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
pub(super) fn is_net_device(word: &[u8]) -> bool {
    word.len() >= b"/dev/tcp/".len()
        && word.contains(&b'/')
        && (contains_ci(word, b"/dev/tcp/") || contains_ci(word, b"/dev/udp/"))
}

/// Sensitive local file/device targets valid for both command args and shell redirections.
pub(super) fn is_sensitive_file_target(arg: &[u8]) -> bool {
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

pub(super) fn is_sensitive_target(arg: &[u8]) -> bool {
    is_sensitive_file_target(arg) || contains_ci(arg, b"http://") || contains_ci(arg, b"https://")
}

/// Check if an argument looks structurally like random ciphertext/noise rather
/// than a real shell flag, path, identifier, or payload argument.
pub(super) fn arg_is_ciphertext_noise(w: &[u8]) -> bool {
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
pub(super) fn has_plausible_shell_arg(args: &[Word<'_>]) -> bool {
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

/// The commands a probe sends to see whether it runs: identity, listing,
/// processes, disks, network and environment.
pub(super) fn is_probe_command(cmd: &[u8]) -> bool {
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

/// Whether `<&` can take `word`: a descriptor (`3-` moves it), `-` or one
/// variable. Any other word, a variable with bytes glued on included, is an
/// "ambiguous redirect" to the shell, so the command does not run.
pub(super) fn is_dup_source(word: &[u8]) -> bool {
    let digits = |w: &[u8]| !w.is_empty() && w.iter().all(u8::is_ascii_digit);
    match word {
        b"-" => true,
        [b'$', b'{', rest @ ..] => rest
            .iter()
            .position(|&b| b == b'}')
            .is_some_and(|end| end + 1 == rest.len()),
        [b'$', name @ ..] => {
            !name.is_empty() && name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        }
        _ => digits(word.strip_suffix(b"-").unwrap_or(word)),
    }
}
