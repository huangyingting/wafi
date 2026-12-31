//! Bounded Redis Serialization Protocol (RESP) and inline command grammar parser.
//!
//! Parses both:
//! 1. Framed RESP arrays (`*<argc>\r\n$<len>\r\n<arg>\r\n...`), which may be
//!    injected via CRLF smuggling into a Redis connection.
//! 2. Inline Redis commands (`EVAL "return redis.call('FLUSHALL')" 0`,
//!    `CONFIG GET *`, `SLAVEOF host port`, `KEYS *`, `FLUSHALL`, `LPUSH k v`),
//!    validating exact command syntax and arity so natural-language prose never
//!    false-positives.

use crate::{Finding, Tier};

const MAX_RESP_ARGS: usize = 32;

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Try parsing a RESP array frame starting at `slice[start..]` (`*<argc>\r\n$<len>\r\n<bytes>\r\n...`).
/// Returns zero-copy `(argv, end_offset)` on a structurally valid RESP frame.
fn parse_resp_frame(slice: &[u8], start: usize) -> Option<(Vec<&[u8]>, usize)> {
    if slice.get(start) != Some(&b'*') {
        return None;
    }
    let mut i = start + 1;
    let argc_window = &slice[i..(i + 5).min(slice.len())];
    let crlf = argc_window.windows(2).position(|w| w == b"\r\n")?;
    let argc_bytes = &slice[i..i + crlf];
    if argc_bytes.is_empty() || !argc_bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let argc: usize = std::str::from_utf8(argc_bytes).ok()?.parse().ok()?;
    if argc == 0 || argc > MAX_RESP_ARGS {
        return None;
    }
    i += crlf + 2;

    let mut argv = Vec::with_capacity(argc);
    for _ in 0..argc {
        if slice.get(i) != Some(&b'$') {
            return None;
        }
        i += 1;
        let len_window = &slice[i..(i + 8).min(slice.len())];
        let len_end = len_window.windows(2).position(|w| w == b"\r\n")?;
        let len_bytes = &slice[i..i + len_end];
        if len_bytes.is_empty() || !len_bytes.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let bulk_len: usize = std::str::from_utf8(len_bytes).ok()?.parse().ok()?;
        i += len_end + 2;
        if i + bulk_len + 2 > slice.len() || &slice[i + bulk_len..i + bulk_len + 2] != b"\r\n" {
            return None;
        }
        argv.push(&slice[i..i + bulk_len]);
        i += bulk_len + 2;
    }

    Some((argv, i))
}

/// Whether `line`'s first word can be an inline command, which is judged only
/// in upper case: other lines are skipped without lexing them.
fn may_start_command(line: &[u8]) -> bool {
    let word = line
        .split(|&b| matches!(b, b' ' | b'\t'))
        .find(|w| !w.is_empty());
    word.is_some_and(|w| matches!(w[0], b'"' | b'\'') || w.iter().all(u8::is_ascii_uppercase))
}

/// Tokenize one Redis inline command line into quoted/unquoted arguments.
fn lex_inline_line(line: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut argv = Vec::new();
    let mut i = 0usize;
    while i < line.len() && argv.len() < MAX_RESP_ARGS {
        while i < line.len() && matches!(line[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= line.len() {
            break;
        }
        if line[i] == b'"' || line[i] == b'\'' {
            let q = line[i];
            i += 1;
            let mut arg = Vec::new();
            let mut closed = false;
            while i < line.len() {
                if line[i] == b'\\' && i + 1 < line.len() {
                    arg.push(line[i + 1]);
                    i += 2;
                    continue;
                }
                if line[i] == q {
                    i += 1;
                    closed = true;
                    break;
                }
                arg.push(line[i]);
                i += 1;
            }
            if !closed {
                return None;
            }
            argv.push(arg);
        } else {
            let start = i;
            while i < line.len() && !matches!(line[i], b' ' | b'\t') {
                i += 1;
            }
            argv.push(line[start..i].to_vec());
        }
    }
    if argv.is_empty() { None } else { Some(argv) }
}

/// Judge a parsed Redis command `argv` by exact command grammar and arity.
/// When `from_resp` is false (inline text), require canonical uppercase command
/// verbs to avoid colliding with English prose.
fn judge_redis_argv<T: AsRef<[u8]>>(
    argv: &[T],
    from_resp: bool,
    span: std::ops::Range<usize>,
    best: &mut Option<Finding>,
) {
    let Some(cmd_raw) = argv.first().map(AsRef::as_ref) else {
        return;
    };
    let arg = |idx: usize| argv[idx].as_ref();
    if !from_resp && !cmd_raw.iter().all(|&b| b.is_ascii_uppercase()) {
        return;
    }
    let cmd: Vec<u8> = cmd_raw.iter().map(u8::to_ascii_uppercase).collect();

    match cmd.as_slice() {
        b"FLUSHALL" | b"FLUSHDB" => {
            let ok_arity = argv.len() == 1
                || (argv.len() == 2
                    && (arg(1).eq_ignore_ascii_case(b"ASYNC")
                        || arg(1).eq_ignore_ascii_case(b"SYNC")));
            if ok_arity {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "nosql.redis_command",
                        context: if from_resp { "redis_resp" } else { "redis" },
                        span,
                    },
                );
            }
        }
        b"EVAL" | b"EVALSHA" => {
            // `EVAL <script> <numkeys> [key ...]`
            if argv.len() >= 3 && arg(2).iter().all(u8::is_ascii_digit) && !arg(2).is_empty() {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "nosql.redis_command",
                        context: if from_resp { "redis_resp" } else { "redis" },
                        span,
                    },
                );
            }
        }
        b"CONFIG" => {
            // `CONFIG GET <pattern>` (3 args) or `CONFIG SET <param> <val>` (4+ args) or `CONFIG REWRITE` (2 args)
            let valid = (argv.len() == 3 && arg(1).eq_ignore_ascii_case(b"GET"))
                || (argv.len() >= 4 && arg(1).eq_ignore_ascii_case(b"SET"))
                || (argv.len() == 2 && arg(1).eq_ignore_ascii_case(b"REWRITE"));
            if valid {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "nosql.redis_command",
                        context: if from_resp { "redis_resp" } else { "redis" },
                        span,
                    },
                );
            }
        }
        b"SLAVEOF" | b"REPLICAOF" => {
            // `SLAVEOF <host> <port>` or `SLAVEOF NO ONE`
            if argv.len() == 3 {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "nosql.redis_command",
                        context: if from_resp { "redis_resp" } else { "redis" },
                        span,
                    },
                );
            }
        }
        b"KEYS" => {
            // `KEYS <glob-pattern>`
            if argv.len() == 2 && arg(1).iter().any(|&b| matches!(b, b'*' | b'?' | b'[')) {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "nosql.redis_command",
                        context: if from_resp { "redis_resp" } else { "redis" },
                        span,
                    },
                );
            }
        }
        b"MODULE" if argv.len() >= 3 && arg(1).eq_ignore_ascii_case(b"LOAD") => {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.redis_command",
                    context: if from_resp { "redis_resp" } else { "redis" },
                    span,
                },
            );
        }
        b"SCRIPT"
            if argv.len() == 3
                && arg(1).eq_ignore_ascii_case(b"LOAD")
                && (from_resp
                    || arg(1) == b"LOAD"
                    || arg(2).contains(&b'(')
                    || arg(2).contains(&b' ')) =>
        {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.redis_command",
                    context: if from_resp { "redis_resp" } else { "redis" },
                    span,
                },
            );
        }
        b"DEBUG"
            if argv.len() >= 2
                && (arg(1).eq_ignore_ascii_case(b"SEGFAULT")
                    || arg(1).eq_ignore_ascii_case(b"SLEEP")
                    || arg(1).eq_ignore_ascii_case(b"CRASH")
                    || arg(1).eq_ignore_ascii_case(b"RESTART")) =>
        {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.redis_command",
                    context: if from_resp { "redis_resp" } else { "redis" },
                    span,
                },
            );
        }
        b"SET"
            if argv.len() >= 3
                && (from_resp
                    || ((arg(1).contains(&b':') || arg(1).starts_with(b"__"))
                        && arg(2).starts_with(b"{"))) =>
        {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.redis_command",
                    context: if from_resp { "redis_resp" } else { "redis" },
                    span,
                },
            );
        }
        b"SCAN"
            if argv.len() >= 4
                && arg(1).iter().all(u8::is_ascii_digit)
                && !arg(1).is_empty()
                && (arg(2).eq_ignore_ascii_case(b"COUNT")
                    || arg(2).eq_ignore_ascii_case(b"MATCH")) =>
        {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.redis_command",
                    context: if from_resp { "redis_resp" } else { "redis" },
                    span,
                },
            );
        }
        b"DUMP"
            if argv.len() == 2
                && (from_resp
                    || arg(1).contains(&b'_')
                    || arg(1).contains(&b':')
                    || arg(1).contains(&b'-')) =>
        {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.redis_command",
                    context: if from_resp { "redis_resp" } else { "redis" },
                    span,
                },
            );
        }
        b"LPUSH" | b"RPUSH"
            // `LPUSH <key> <element> [element ...]`
            if argv.len() >= 3 =>
        {
            update_best(
                best,
                Finding {
                    tier: Tier::Medium,
                    construct: "nosql.redis_command",
                    context: if from_resp { "redis_resp" } else { "redis" },
                    span,
                },
            );
        }
        _ => {}
    }
}

/// Detect Redis RESP protocol frames, inline Redis admin/exfil commands, and
/// Lua `redis.call(...)` / `redis.pcall(...)` invocations.
pub(crate) fn detect_redis(input: &[u8], best: &mut Option<Finding>) {
    // 1. Scan for RESP array frames (`*<argc>\r\n$...`).
    if input.contains(&b'*') && input.windows(2).any(|w| w == b"\r\n") {
        let mut pos = 0usize;
        while let Some(rel) = input[pos..].iter().position(|&b| b == b'*') {
            let start = pos + rel;
            if let Some((argv, end)) = parse_resp_frame(input, start) {
                judge_redis_argv(&argv, true, start..end, best);
                pos = end;
            } else {
                pos = start + 1;
            }
        }
    }

    // 2. Inline Redis command lines (single line, real CRLF, or literal `\r\n` escaped CRLF smuggling).
    {
        let unescaped_owned;
        let escaped_break = wafi_common::find::byte_iter(b'\\', input)
            .any(|i| matches!(input.get(i + 1), Some(b'r' | b'n')));
        let effective: &[u8] = if escaped_break {
            let mut buf = Vec::with_capacity(input.len());
            let mut i = 0;
            while i < input.len() {
                if input[i] == b'\\' && i + 1 < input.len() {
                    match input[i + 1] {
                        b'r' => {
                            buf.push(b'\r');
                            i += 2;
                            continue;
                        }
                        b'n' => {
                            buf.push(b'\n');
                            i += 2;
                            continue;
                        }
                        _ => {}
                    }
                }
                buf.push(input[i]);
                i += 1;
            }
            unescaped_owned = buf;
            &unescaped_owned
        } else {
            input
        };

        for line in effective.split(|&b| b == b'\n') {
            let mut line = line.strip_suffix(b"\r").unwrap_or(line).trim_ascii();
            if line.len() >= 2
                && ((line[0] == b'"' && line[line.len() - 1] == b'"')
                    || (line[0] == b'\'' && line[line.len() - 1] == b'\''))
            {
                line = &line[1..line.len() - 1];
            }
            // Only an upper-case command is judged: skip other lines unlexed.
            if line.len() > 256 || !may_start_command(line) {
                continue;
            }
            if let Some(argv) = lex_inline_line(line) {
                judge_redis_argv(&argv, false, 0..input.len(), best);
            }
            if best.as_ref().is_some_and(|b| b.tier == Tier::High) {
                break;
            }
        }
    }
}
