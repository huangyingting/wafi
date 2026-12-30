//! Server-side code injection semantic analyser (`Language::Code`).
//!
//! Covers direct server-side execution sinks across PHP, Python, Node.js, Java,
//! Ruby, JSP/ASP.NET directives, and Server-Side Includes (SSI). Every scanner
//! is strictly single-pass O(N) with monotonic closing-delimiter caches so
//! repeated unclosed tags (`<?php `, `<%@ page `, `<!--#exec `) never amplify
//! CPU (#157).

use crate::profile::{
    ByteClass, ByteProfile, contains_ci, find_byte, find_ci, scan_with_head_tail,
};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;

/// Fast prefilter: code injection needs `(` (function calls), `<` + `?`/`%`/`#`
/// (PHP/JSP/SSI tags), or Ruby `%x(...)`.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 6 {
        return false;
    }
    if profile.has(ByteClass::Lt)
        && profile.has_any(
            ByteClass::Question as u32 | ByteClass::Percent as u32 | ByteClass::Hash as u32,
        )
    {
        return true;
    }
    profile.has(ByteClass::Paren) && profile.has_alpha()
}

pub struct CodeAnalyser;

impl Analyser for CodeAnalyser {
    fn language(&self) -> Language {
        Language::Code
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

/// Single-pass check for PHP sink calls/superglobals inside a `<?php ... ?>` body.
/// Anchored on `(` / `[` / whitespace so a body is scanned strictly ONCE (O(N)).
fn body_has_php_sink(body: &[u8]) -> bool {
    for (idx, &b) in body.iter().enumerate() {
        match b {
            b'(' => {
                let mut s = idx;
                while s > 0 && idx - s < 24 {
                    let c = body[s - 1];
                    if c.is_ascii_alphanumeric() || c == b'_' {
                        s -= 1;
                    } else {
                        break;
                    }
                }
                let ident = &body[s..idx];
                if ident.len() >= 3
                    && [
                        b"system".as_slice(),
                        b"exec",
                        b"shell_exec",
                        b"passthru",
                        b"proc_open",
                        b"popen",
                        b"eval",
                        b"assert",
                        b"phpinfo",
                        b"md5",
                        b"base64_decode",
                        b"gethostbyname",
                        b"file_get_contents",
                        b"file_put_contents",
                        b"readfile",
                        b"print",
                        b"print_r",
                        b"var_dump",
                        b"die",
                        b"exit",
                        b"call_user_func",
                        b"call_user_func_array",
                    ]
                    .iter()
                    .any(|kw| ident.eq_ignore_ascii_case(kw))
                {
                    return true;
                }
            }
            b'[' if idx >= 5 => {
                let mut s = idx;
                while s > 0 && idx - s < 12 {
                    let c = body[s - 1];
                    if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
                        s -= 1;
                    } else {
                        break;
                    }
                }
                let ident = &body[s..idx];
                if ident.eq_ignore_ascii_case(b"$_get")
                    || ident.eq_ignore_ascii_case(b"$_post")
                    || ident.eq_ignore_ascii_case(b"$_request")
                    || ident.eq_ignore_ascii_case(b"$_cookie")
                {
                    return true;
                }
            }
            b' ' | b'\t' if idx >= 4 => {
                let word_ok = |kw: &[u8]| {
                    idx >= kw.len()
                        && body[idx - kw.len()..idx].eq_ignore_ascii_case(kw)
                        && (idx == kw.len()
                            || !(body[idx - kw.len() - 1].is_ascii_alphanumeric()
                                || body[idx - kw.len() - 1] == b'_'))
                };
                if word_ok(b"echo") || word_ok(b"print") {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Strictly O(N) PHP execution tag detector (`<?php ... ?>`, `<?= ... ?>`).
/// Advances past each scanned tag body to `body_end + 2` (or breaks at EOF),
/// preventing quadratic re-scanning of unclosed `<?php ` sequences (#157).
fn find_php_tag(slice: &[u8]) -> Option<Finding> {
    let mut i = 0usize;
    while i + 4 < slice.len() {
        match find_byte(&slice[i..slice.len() - 4], b'<') {
            Some(k) => i += k,
            None => break,
        }
        if slice[i] == b'<' && slice[i + 1] == b'?' {
            let after = &slice[i + 2..];
            let body_start = if after.len() >= 3
                && after[..3].eq_ignore_ascii_case(b"php")
                && after.get(3).is_some_and(|&b| b.is_ascii_whitespace())
            {
                Some(i + 5)
            } else if after.first() == Some(&b'=') {
                Some(i + 3)
            } else {
                None
            };
            if let Some(bs) = body_start {
                let close = slice[bs..].windows(2).position(|w| w == b"?>");
                let body_end = close.map(|r| bs + r).unwrap_or(slice.len());
                if body_has_php_sink(&slice[bs..body_end]) {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "code.php_tag",
                        context: "php",
                        span: i..(body_end + 2).min(slice.len()),
                    });
                }
                // Any nested `<?php` inside `bs..body_end` shares the same `body_end`,
                // so its body was already scanned above. Jump straight past `?>` or stop.
                i = match close {
                    Some(_) => (body_end + 2).min(slice.len()),
                    None => break,
                };
                continue;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    None
}

/// Strictly O(N) JSP / ASP.NET directive detector (`<%@ page ... %>`, `<%@ Register ... %>`).
fn find_jsp_aspnet_directive(slice: &[u8]) -> Option<Finding> {
    let mut i = 0usize;
    let mut next_close: Option<usize> = None;
    while i + 8 < slice.len() {
        match find_byte(&slice[i..slice.len() - 8], b'<') {
            Some(k) => i += k,
            None => break,
        }
        if slice[i] == b'<' && slice[i + 1] == b'%' && slice[i + 2] == b'@' {
            let mut j = i + 3;
            while j < slice.len() && slice[j].is_ascii_whitespace() {
                j += 1;
            }
            let kw_start = j;
            while j < slice.len() && slice[j].is_ascii_alphabetic() {
                j += 1;
            }
            let kw = &slice[kw_start..j];
            let is_directive = kw.eq_ignore_ascii_case(b"page")
                || kw.eq_ignore_ascii_case(b"import")
                || kw.eq_ignore_ascii_case(b"include")
                || kw.eq_ignore_ascii_case(b"taglib")
                || kw.eq_ignore_ascii_case(b"register")
                || kw.eq_ignore_ascii_case(b"assembly")
                || kw.eq_ignore_ascii_case(b"control");
            if is_directive && slice.get(j).is_some_and(u8::is_ascii_whitespace) {
                let close_pos = match next_close {
                    Some(pos) if pos >= j => pos,
                    _ => {
                        let rel = slice[j..].windows(2).position(|w| w == b"%>")?;
                        let pos = j + rel;
                        next_close = Some(pos);
                        pos
                    }
                };
                let body = &slice[j..close_pos];
                if body.contains(&b'=') {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "code.jsp_aspnet_directive",
                        context: "jsp_aspnet",
                        span: i..(close_pos + 2),
                    });
                }
                i = close_pos + 2;
                continue;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    None
}

/// Strictly O(N) Server-Side Include directive detector (`<!--#exec cmd=...-->`,
/// `<!--#include virtual=...-->`, `<!--#set var=...-->`, `<!--#echo var=...-->`,
/// `<!--#printenv-->`).
fn find_ssi_directive(slice: &[u8]) -> Option<Finding> {
    let mut i = 0usize;
    let mut next_close: Option<usize> = None;
    // Monotonic watermarks: once a scan to `pos` finds no matching attribute,
    // no later `<!--#` before `pos` can match either (suffix of the same span).
    let mut no_exec_before = 0usize;
    let mut no_set_before = 0usize;
    let mut no_inc_before = 0usize;
    let mut no_echo_before = 0usize;
    while i + 8 < slice.len() {
        match find_byte(&slice[i..slice.len() - 8], b'<') {
            Some(k) => i += k,
            None => break,
        }
        if slice[i..].starts_with(b"<!--#") {
            let body_start = i + 5;
            let pos = match next_close {
                Some(pos) if pos >= body_start => pos,
                _ => {
                    let rel = slice[body_start..].windows(3).position(|w| w == b"-->")?;
                    let pos = body_start + rel;
                    next_close = Some(pos);
                    pos
                }
            };
            let rest = &slice[body_start..pos];
            let is_ssi_cmd = if rest.len() >= 4
                && rest[..4].eq_ignore_ascii_case(b"exec")
                && rest.get(4).is_some_and(u8::is_ascii_whitespace)
            {
                if pos <= no_exec_before {
                    false
                } else if contains_ci(rest, b"cmd=") || contains_ci(rest, b"cgi=") {
                    true
                } else {
                    no_exec_before = pos;
                    false
                }
            } else if rest.len() >= 3
                && rest[..3].eq_ignore_ascii_case(b"set")
                && rest.get(3).is_some_and(u8::is_ascii_whitespace)
            {
                if pos <= no_set_before {
                    false
                } else if contains_ci(rest, b"var=") {
                    true
                } else {
                    no_set_before = pos;
                    false
                }
            } else if rest.len() >= 7
                && rest[..7].eq_ignore_ascii_case(b"include")
                && rest.get(7).is_some_and(u8::is_ascii_whitespace)
            {
                if pos <= no_inc_before {
                    false
                } else if contains_ci(rest, b"virtual=") || contains_ci(rest, b"file=") {
                    true
                } else {
                    no_inc_before = pos;
                    false
                }
            } else if rest.len() >= 4
                && rest[..4].eq_ignore_ascii_case(b"echo")
                && rest.get(4).is_some_and(u8::is_ascii_whitespace)
            {
                if pos <= no_echo_before {
                    false
                } else if contains_ci(rest, b"var=") {
                    true
                } else {
                    no_echo_before = pos;
                    false
                }
            } else {
                rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"printenv")
            };
            if is_ssi_cmd {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.ssi_directive",
                    context: "ssi",
                    span: i..(pos + 3),
                });
            }
            i = body_start;
        } else {
            i += 1;
        }
    }
    None
}

#[inline]
fn is_ident_boundary_before(slice: &[u8], start: usize) -> bool {
    start == 0 || !(slice[start - 1].is_ascii_alphanumeric() || slice[start - 1] == b'_')
}

/// Detect bare server-side code execution calls across PHP, Python, Node.js,
/// Java, and Ruby in a single pass anchored on `(`.
fn find_bare_code_exec(slice: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if !profile.has(ByteClass::Paren) {
        return None;
    }

    // Only a `(` starts a call: visit each one.
    let mut from = 0usize;
    while let Some(k) = find_byte(&slice[from..], b'(') {
        let idx = from + k;
        from = idx + 1;
        if idx < 2 {
            continue;
        }

        // Ruby `%x(cmd)` shell execution syntax.
        if idx >= 2
            && slice[idx - 2] == b'%'
            && slice[idx - 1] == b'x'
            && is_ident_boundary_before(slice, idx - 2)
            && let Some(rel_close) = slice[idx + 1..slice.len().min(idx + 128)]
                .iter()
                .position(|&c| c == b')')
        {
            let inner = slice[idx + 1..idx + 1 + rel_close].trim_ascii();
            let cmd = inner
                .split(|&c| c.is_ascii_whitespace() || c == b'/')
                .find(|w| !w.is_empty())
                .unwrap_or(&[]);
            if matches!(
                cmd,
                b"id"
                    | b"whoami"
                    | b"uname"
                    | b"cat"
                    | b"sh"
                    | b"bash"
                    | b"curl"
                    | b"wget"
                    | b"nc"
                    | b"ls"
                    | b"pwd"
                    | b"env"
                    | b"python"
                    | b"python3"
                    | b"perl"
            ) {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.ruby_exec",
                    context: "ruby",
                    span: (idx - 2)..(idx + 1 + rel_close + 1),
                });
            }
        }

        // Extract identifier (and optional `receiver.` prefix) immediately before `(`.
        let mut fn_start = idx;
        while fn_start > 0 && idx - fn_start < 32 {
            let c = slice[fn_start - 1];
            if c.is_ascii_alphanumeric() || c == b'_' {
                fn_start -= 1;
            } else {
                break;
            }
        }
        let func = &slice[fn_start..idx];
        if func.is_empty() {
            continue;
        }
        let after = slice[idx + 1..slice.len().min(idx + 256)].trim_ascii_start();

        // Check `receiver.method(` patterns first (Java, Python, Node.js, Ruby).
        if fn_start >= 2 && slice[fn_start - 1] == b'.' {
            let dot = fn_start - 1;
            let mut recv_start = dot;
            while recv_start > 0 && dot - recv_start < 48 {
                let c = slice[recv_start - 1];
                if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'(' | b')') {
                    recv_start -= 1;
                } else {
                    break;
                }
            }
            let recv = &slice[recv_start..dot];

            // Java: `Runtime.getRuntime().exec(...)`, `java.lang.Runtime.getRuntime()`
            if func.eq_ignore_ascii_case(b"exec")
                && contains_ci(recv, b"getruntime()")
                && !after.is_empty()
            {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.java_exec",
                    context: "java",
                    span: recv_start..(idx + 1).min(slice.len()),
                });
            }
            if func.eq_ignore_ascii_case(b"getruntime")
                && (recv.eq_ignore_ascii_case(b"runtime")
                    || contains_ci(recv, b"java.lang.runtime"))
                && contains_ci(&slice[idx..][..], b".exec(")
            {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.java_exec",
                    context: "java",
                    span: recv_start..(idx + 2).min(slice.len()),
                });
            }
            if func.eq_ignore_ascii_case(b"processbuilder")
                && (contains_ci(recv, b"java.lang") || recv.is_empty())
            {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.java_exec",
                    context: "java",
                    span: recv_start..(idx + 1).min(slice.len()),
                });
            }

            // Node.js: `process.mainModule.require(...)`, `._load('child_process')`
            if func == b"require"
                && contains_ci(recv, b"process.mainmodule")
                && matches!(after.first(), Some(b'\'' | b'"'))
            {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.node_exec",
                    context: "nodejs",
                    span: recv_start..(idx + 1).min(slice.len()),
                });
            }
            if func == b"_load"
                && (contains_ci(after, b"child_process") || contains_ci(recv, b"mainmodule"))
            {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.node_exec",
                    context: "nodejs",
                    span: recv_start..(idx + 1).min(slice.len()),
                });
            }

            // Python: `os.popen(...)`, `os.system(...)`, `subprocess.Popen(...)`
            if ((recv == b"os" && matches!(func, b"popen" | b"system" | b"execv" | b"execve"))
                || (recv == b"subprocess"
                    && matches!(
                        func,
                        b"Popen" | b"call" | b"check_output" | b"check_call" | b"run"
                    )))
                && matches!(after.first(), Some(b'\'' | b'"' | b'['))
            {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.python_exec",
                    context: "python",
                    span: recv_start..(idx + 1).min(slice.len()),
                });
            }

            // Ruby: `IO.popen(...)`, `Kernel.system(...)`, `Kernel.exec(...)`
            if ((recv == b"IO" && func == b"popen")
                || (recv == b"Kernel" && matches!(func, b"system" | b"exec")))
                && matches!(after.first(), Some(b'\'' | b'"'))
            {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.ruby_exec",
                    context: "ruby",
                    span: recv_start..(idx + 1).min(slice.len()),
                });
            }
            continue;
        }

        // Bare (non-method) function calls: ensure clean word boundary before `func`.
        if !is_ident_boundary_before(slice, fn_start) {
            continue;
        }

        // Node.js: `require('child_process')` / `require("child_process")`
        if func == b"require"
            && (after.starts_with(b"'child_process'") || after.starts_with(b"\"child_process\""))
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "code.node_exec",
                context: "nodejs",
                span: fn_start..(idx + 18).min(slice.len()),
            });
        }

        // Java: `new ProcessBuilder(...)`
        if func == b"ProcessBuilder"
            && fn_start >= 4
            && slice[..fn_start].trim_ascii_end().ends_with(b"new")
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "code.java_exec",
                context: "java",
                span: fn_start.saturating_sub(4)..(idx + 1).min(slice.len()),
            });
        }

        // Python: `__import__('os')`, `eval(compile(...))`, `exec("import os...")`
        if func == b"__import__"
            && (after.starts_with(b"'os'")
                || after.starts_with(b"\"os\"")
                || after.starts_with(b"'subprocess'")
                || after.starts_with(b"\"subprocess\"")
                || after.starts_with(b"'pty'")
                || after.starts_with(b"\"pty\"")
                || after.starts_with(b"'builtins'")
                || after.starts_with(b"\"builtins\""))
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "code.python_exec",
                context: "python",
                span: fn_start..(idx + 16).min(slice.len()),
            });
        }
        if (func == b"eval" || func == b"exec") && after.starts_with(b"compile(") {
            let tail = &slice[idx..slice.len().min(idx + 512)];
            if contains_ci(tail, b"import ")
                || contains_ci(tail, b"__import__")
                || contains_ci(tail, b"sleep(")
                || contains_ci(tail, b"system(")
                || contains_ci(tail, b"popen(")
            {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.python_exec",
                    context: "python",
                    span: fn_start..(idx + 16).min(slice.len()),
                });
            }
        }
        if func == b"exec"
            && matches!(after.first(), Some(b'\'' | b'"'))
            && (contains_ci(after, b"import ") || contains_ci(after, b"__import__"))
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "code.python_exec",
                context: "python",
                span: fn_start..(idx + 16).min(slice.len()),
            });
        }

        // PHP bare code injection sinks:
        // - `phpinfo()`
        // - `eval($_POST[...])`, `assert($_POST[...])`
        // - `system('...')`, `shell_exec('...')`, `passthru('...')`, `proc_open('...')`, `popen('...')`
        // - `call_user_func('system', ...)`
        // - `file_put_contents(..., '<?php...')`
        if func.eq_ignore_ascii_case(b"phpinfo") && after.starts_with(b")") {
            return Some(Finding {
                tier: Tier::High,
                construct: "code.php_exec",
                context: "php",
                span: fn_start..(idx + 2).min(slice.len()),
            });
        }
        if (func.eq_ignore_ascii_case(b"eval") || func.eq_ignore_ascii_case(b"assert"))
            && (after.len() >= 6
                && (after[..6].eq_ignore_ascii_case(b"$_post")
                    || after[..5].eq_ignore_ascii_case(b"$_get")
                    || (after.len() >= 9 && after[..9].eq_ignore_ascii_case(b"$_request"))
                    || (after.len() >= 8 && after[..8].eq_ignore_ascii_case(b"$_cookie"))
                    || contains_ci(after, b"base64_decode(")))
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "code.php_exec",
                context: "php",
                span: fn_start..(idx + 12).min(slice.len()),
            });
        }
        if (func.eq_ignore_ascii_case(b"shell_exec")
            || func.eq_ignore_ascii_case(b"passthru")
            || func.eq_ignore_ascii_case(b"proc_open"))
            && matches!(after.first(), Some(b'\'' | b'"' | b'$'))
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "code.php_exec",
                context: "php",
                span: fn_start..(idx + 12).min(slice.len()),
            });
        }
        if func.eq_ignore_ascii_case(b"system")
            && matches!(after.first(), Some(b'\'' | b'"' | b'$'))
            && after.contains(&b')')
        {
            // Guard against English prose like `system("description")`: require
            // a quoted short shell command / superglobal or semicolon/comment syntax.
            let is_php_var = after.starts_with(b"$_");
            let arg_ok = if is_php_var {
                true
            } else {
                let q = after[0];
                after[1..].iter().position(|&c| c == q).is_some_and(|qend| {
                    let inner = after[1..1 + qend].trim_ascii();
                    !inner.is_empty() && inner.len() <= 128 && {
                        let first_word = inner
                            .split(|&c| c.is_ascii_whitespace() || c == b'/' || c == b';')
                            .find(|w| !w.is_empty())
                            .unwrap_or(&[]);
                        matches!(
                            first_word,
                            b"id"
                                | b"whoami"
                                | b"uname"
                                | b"cat"
                                | b"ls"
                                | b"sh"
                                | b"bash"
                                | b"cmd"
                                | b"cmd.exe"
                                | b"curl"
                                | b"wget"
                                | b"nc"
                                | b"pwd"
                                | b"env"
                                | b"dir"
                                | b"echo"
                                | b"ping"
                                | b"sleep"
                                | b"rm"
                                | b"chmod"
                                | b"python"
                                | b"python3"
                                | b"perl"
                                | b"php"
                        ) || inner.contains(&b'/')
                            || inner.contains(&b'|')
                            || inner.contains(&b';')
                    }
                })
            };
            if arg_ok {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "code.php_exec",
                    context: "php",
                    span: fn_start..(idx + 12).min(slice.len()),
                });
            }
        }
        if (func.eq_ignore_ascii_case(b"call_user_func")
            || func.eq_ignore_ascii_case(b"call_user_func_array"))
            && (contains_ci(after, b"system")
                || contains_ci(after, b"exec")
                || contains_ci(after, b"passthru")
                || contains_ci(after, b"assert")
                || contains_ci(after, b"eval")
                || contains_ci(after, b"popen")
                || contains_ci(after, b"$_"))
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "code.php_exec",
                context: "php",
                span: fn_start..(idx + 16).min(slice.len()),
            });
        }
        if func.eq_ignore_ascii_case(b"file_put_contents")
            && (contains_ci(after, b"<?php")
                || contains_ci(after, b"<?=")
                || contains_ci(after, b".php")
                || contains_ci(after, b"$_"))
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "code.php_exec",
                context: "php",
                span: fn_start..(idx + 18).min(slice.len()),
            });
        }
    }

    // Bare `java.lang.Runtime` / `new java.lang.ProcessBuilder` without direct `.` before `(`.
    if profile.has(ByteClass::Dot)
        && let Some(pos) = find_ci(slice, b"new java.lang.processbuilder(")
    {
        return Some(Finding {
            tier: Tier::High,
            construct: "code.java_exec",
            context: "java",
            span: pos..(pos + 29).min(slice.len()),
        });
    }

    None
}

fn detect_window(slice: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if !maybe_matches(profile) {
        return None;
    }
    if profile.has(ByteClass::Lt) {
        if profile.has(ByteClass::Question)
            && let Some(f) = find_php_tag(slice)
        {
            return Some(f);
        }
        if profile.has(ByteClass::Percent)
            && slice.contains(&b'@')
            && let Some(f) = find_jsp_aspnet_directive(slice)
        {
            return Some(f);
        }
        if profile.has(ByteClass::Hash)
            && let Some(f) = find_ssi_directive(slice)
        {
            return Some(f);
        }
    }
    if profile.has(ByteClass::Dollar)
        && profile.has(ByteClass::Brace)
        && let Some(f) = find_php_complex_call(slice)
    {
        return Some(f);
    }
    find_bare_code_exec(slice, profile)
}

/// The end of the PHP argument list opening at `slice[open] == b'('`, or
/// `None` when it does not close before an unquoted `{`, `}` or `;` (which
/// cannot appear in a call inside `${...}`). Quoted strings are skipped, so
/// a scan is long only across a string, and two scans never read the same
/// string: the cost over all calls in a value stays linear.
fn php_call_close(slice: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open;
    while i < slice.len() {
        match slice[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            q @ (b'\'' | b'"') => {
                i += 1;
                while i < slice.len() && slice[i] != q {
                    if slice[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'{' | b'}' | b';' => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

/// PHP's complex (curly) syntax in a double-quoted string or `eval`:
/// `{${expr}}` evaluates `expr` to name a variable, so `{${sleep(20)}}` or
/// `{${system('id')}}` calls the function (#163). Any call counts: the
/// construct has no other use than evaluating an expression. The call must
/// close and the construct end with `}}`, as PHP requires.
fn find_php_complex_call(slice: &[u8]) -> Option<Finding> {
    let mut from = 0usize;
    while let Some(rel) = find_ci(&slice[from..], b"{${") {
        let start = from + rel;
        let mut k = start + 3;
        while k < slice.len() && slice[k].is_ascii_whitespace() {
            k += 1;
        }
        let ident = k;
        while k < slice.len()
            && (slice[k].is_ascii_alphanumeric() || matches!(slice[k], b'_' | b'\\'))
        {
            k += 1;
        }
        let named = k > ident
            && (slice[ident].is_ascii_alphabetic() || matches!(slice[ident], b'_' | b'\\'));
        while k < slice.len() && slice[k].is_ascii_whitespace() {
            k += 1;
        }
        if named
            && slice.get(k) == Some(&b'(')
            && let Some(close) = php_call_close(slice, k)
            && slice[close..]
                .iter()
                .filter(|b| !b.is_ascii_whitespace())
                .take(2)
                .eq(b"}}".iter())
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "code.php_exec",
                context: "php_complex_syntax",
                span: start..(k + 1).min(slice.len()),
            });
        }
        from = start + 3;
    }
    None
}

/// Detect server-side code injection in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    inspect_with_profile(input, profile).finding
}

pub fn inspect_with_profile(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    if !maybe_matches(profile) {
        return AnalysisOutcome::default();
    }
    let (finding, truncated) = scan_with_head_tail(input, profile, MAX_SCAN_BYTES, detect_window);
    let incomplete = truncated.map(|scanned_bytes| IncompleteInspection {
        language: Some(Language::Code),
        reason: "scan_bytes_truncated",
        scanned_bytes,
        input_bytes: input.len(),
    });
    AnalysisOutcome {
        finding,
        incomplete,
    }
}
