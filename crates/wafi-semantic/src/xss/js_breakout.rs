//! Breaking out of a script string into code, and script-body sinks.

use super::uri_css::check_dangerous_uri;
use super::{js_is_executable, update_best};
use crate::profile::{ByteClass, ByteProfile, contains_ci, find, find_byte};
use crate::{Finding, Tier};

/// Monotonic comment-delimiter cache for `strip_js_breakout_delimiter` so
/// pathological `"//`×32k or `"/*`×32k floods remain strictly O(N) (#157).
#[derive(Default)]
struct BreakoutCommentCache {
    lt_scan_from: usize,
    next_lt: usize,
    lt_valid: bool,
    lt_eof: bool,
    lt_eof_from: usize,
    block_scan_from: usize,
    next_block_end: usize,
    next_block_last_lt: Option<usize>,
    block_valid: bool,
    block_eof: bool,
    block_eof_from: usize,
    comment_steps: usize,
    comment_bytes_scanned: usize,
    paren_skips: usize,
    budget_hit: bool,
}

/// Strip a JS binary/statement/member delimiter right after a closing host quote
/// (`;`, `)`, `}`, `]`, `[`, `.`, `?.`, `+`, `-`, `*`, `/`, `%`, `^`, `,`, `|`, `&`, `?`,
/// `=`, `!`, `<`, `>`, `:`, `in`, `of`, `instanceof`, or ECMAScript LineTerminator
/// ASI). Skips ECMAScript whitespace (including `\x0b`, NBSP, BOM, U+2028/U+2029)
/// and leading `//` / `/*...*/` comments in strictly O(N) amortized time via `cache`.
fn strip_js_breakout_delimiter<'a>(
    input: &'a [u8],
    start: usize,
    cache: &mut BreakoutCommentCache,
) -> Option<(u8, &'a [u8])> {
    const MAX_COMMENT_STEPS: usize = 16_384;
    let max_comment_bytes = input.len().saturating_mul(4).max(65_536);
    let after = &input[start..];
    let mut pos = 0usize;
    let mut had_newline = false;
    while pos < after.len() {
        let lt = crate::js::js_line_terminator_len(after, pos);
        if lt > 0 {
            had_newline = true;
            pos += lt;
            continue;
        }
        let ws = crate::js::js_ws_len(after, pos);
        if ws > 0 {
            pos += ws;
            continue;
        }
        if after[pos..].starts_with(b"//") {
            let abs = start + pos + 2;
            if cache.lt_eof && abs >= cache.lt_eof_from {
                return None;
            }
            if cache.lt_valid && abs >= cache.lt_scan_from && abs <= cache.next_lt {
                pos = cache.next_lt - start;
                continue;
            }
            if cache.comment_steps >= MAX_COMMENT_STEPS
                || cache.comment_bytes_scanned >= max_comment_bytes
            {
                cache.budget_hit = true;
                return None;
            }
            let mut k = abs;
            let mut found = None;
            while k < input.len() {
                if cache.lt_eof && k >= cache.lt_eof_from {
                    break;
                }
                if cache.comment_bytes_scanned >= max_comment_bytes {
                    cache.budget_hit = true;
                    return None;
                }
                cache.comment_bytes_scanned += 1;
                if crate::js::js_line_terminator_len(input, k) > 0 {
                    found = Some(k);
                    break;
                }
                k += 1;
            }
            cache.comment_steps += 1;
            if let Some(lt_pos) = found {
                cache.lt_scan_from = abs;
                cache.next_lt = lt_pos;
                cache.lt_valid = true;
                pos = lt_pos - start;
                continue;
            } else {
                cache.lt_eof = true;
                cache.lt_eof_from = abs;
                return None;
            }
        }
        if after[pos..].starts_with(b"/*") {
            let abs = start + pos + 2;
            if cache.block_eof && abs >= cache.block_eof_from {
                return None;
            }
            if cache.block_valid && abs >= cache.block_scan_from && abs <= cache.next_block_end {
                had_newline |= cache.next_block_last_lt.is_some_and(|p| p >= abs);
                pos = cache.next_block_end + 2 - start;
                continue;
            }
            if cache.comment_steps >= MAX_COMMENT_STEPS
                || cache.comment_bytes_scanned >= max_comment_bytes
            {
                cache.budget_hit = true;
                return None;
            }
            let mut k = abs;
            let mut closed = false;
            let mut last_lt = None;
            while k + 1 < input.len() {
                if cache.block_eof && k >= cache.block_eof_from {
                    break;
                }
                if cache.comment_bytes_scanned >= max_comment_bytes {
                    cache.budget_hit = true;
                    return None;
                }
                if input[k] == b'*' && input[k + 1] == b'/' {
                    closed = true;
                    break;
                }
                let clt = crate::js::js_line_terminator_len(input, k);
                if clt > 0 {
                    last_lt = Some(k);
                    cache.comment_bytes_scanned += clt;
                    k += clt;
                } else {
                    cache.comment_bytes_scanned += 1;
                    k += 1;
                }
            }
            cache.comment_steps += 1;
            if !closed {
                cache.block_eof = true;
                cache.block_eof_from = abs;
                return None;
            }
            cache.block_scan_from = abs;
            cache.next_block_end = k;
            cache.next_block_last_lt = last_lt;
            cache.block_valid = true;
            had_newline |= last_lt.is_some();
            pos = k + 2 - start;
            continue;
        }
        break;
    }
    let trimmed = &after[pos..];
    let &first = trimmed.first()?;
    // Multi-char operators first so `' || alert(1)//` strips the whole `||`.
    for op in [
        &b"==="[..],
        b"!==",
        b">>>",
        b"||",
        b"&&",
        b"??",
        b"==",
        b"!=",
        b"<=",
        b">=",
        b"**",
        b"<<",
        b">>",
    ] {
        if trimmed.starts_with(op) {
            return Some((first, &trimmed[op.len()..]));
        }
    }
    let is_member_rhs = |s: &[u8], off: usize| -> bool {
        s.get(off).is_some_and(|&b| {
            b.is_ascii_alphabetic()
                || matches!(b, b'_' | b'$')
                || crate::js::js_ws_len(s, off) > 0
                || crate::js::js_line_terminator_len(s, off) > 0
                || s[off..].starts_with(b"/*")
                || s[off..].starts_with(b"//")
        })
    };
    // Optional chaining (`'?.[alert(1)]//`, `'?.(alert(1))//`, `'?.match(alert(1))//`)
    // before single-char `?` so the leading `.` is not left behind.
    if trimmed.starts_with(b"?.") {
        if let Some(&next) = trimmed.get(2)
            && matches!(next, b'[' | b'(')
        {
            return Some((next, &trimmed[2..]));
        }
        if is_member_rhs(trimmed, 2) {
            return Some((b'.', &trimmed[2..]));
        }
    }
    // Computed member access `'[alert(1)]//` and direct call `'(alert(1))//`
    // (ECMAScript EvaluateCall evaluates argument expressions before checking
    // IsCallable): keep `[`/`(` so `analyze_breakout` parses the full expression.
    if matches!(first, b'[' | b'(') {
        return Some((first, trimmed));
    }
    // Property/method access `'.match(alert(1))//` or `'./**/match(alert(1))//`:
    // require an identifier start, JS whitespace/LineTerminator, or comment after `.`.
    if first == b'.' && is_member_rhs(trimmed, 1) {
        return Some((b'.', &trimmed[1..]));
    }
    if matches!(
        first,
        b';' | b')'
            | b'}'
            | b']'
            | b'+'
            | b'-'
            | b'*'
            | b'/'
            | b'%'
            | b'^'
            | b','
            | b'|'
            | b'&'
            | b'?'
            | b'='
            | b'!'
            | b'<'
            | b'>'
            | b':'
    ) {
        return Some((first, &trimmed[1..]));
    }
    let is_kw_delim = |s: &[u8], off: usize| -> bool {
        s.get(off).is_some_and(|&b| {
            (!b.is_ascii_alphanumeric() && b != b'_' && b != b'$' && b < 0x80)
                || crate::js::js_ws_len(s, off) > 0
                || crate::js::js_line_terminator_len(s, off) > 0
        })
    };
    if trimmed.len() > 10 && &trimmed[..10] == b"instanceof" && is_kw_delim(trimmed, 10) {
        return Some((b'i', &trimmed[10..]));
    }
    if trimmed.len() > 2
        && (trimmed[..2] == *b"in" || trimmed[..2] == *b"of")
        && is_kw_delim(trimmed, 2)
    {
        return Some((b'i', &trimmed[2..]));
    }
    if had_newline {
        // Automatic Semicolon Insertion after closing quote + LineTerminator (`'\nalert(1)//`, `'\u{2028}alert(1)//`).
        return Some((b'\n', trimmed));
    }
    None
}

#[inline]
fn is_odd_backslash_escaped(input: &[u8], idx: usize) -> bool {
    let mut bs = 0usize;
    let mut k = idx;
    while k > 0 && input[k - 1] == b'\\' {
        bs += 1;
        k -= 1;
    }
    bs % 2 == 1
}

/// Returns true ONLY when every byte of `stmt` up to the next `"` (or EOF)
/// consists exclusively of pure JSON scalars (`true`, `false`, `null`, strict
/// JSON numbers) and JSON structural punctuation (`,`, `{`, `}`, `[`, `]`,
/// ASCII whitespace), with at least one scalar present. Because
/// `analyze_breakout` with `stop_at_quote = Some(b'"')` stops before the next
/// `"`, such slots contain no identifiers, operators, or calls and can never
/// execute JS (`",1,alert(1))//` and `",1];alert(1)//` return `false`).
fn is_pure_json_scalar_slot(stmt: &[u8]) -> bool {
    const MAX_SCALAR_SCAN: usize = 256;
    let mut pos = 0usize;
    let mut saw_scalar = false;
    while pos < stmt.len() {
        if pos >= MAX_SCALAR_SCAN {
            return false;
        }
        while pos < stmt.len() && stmt[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= stmt.len() || stmt[pos] == b'"' {
            return saw_scalar;
        }
        if matches!(stmt[pos], b',' | b'{' | b'}' | b'[' | b']') {
            if !saw_scalar {
                return false;
            }
            pos += 1;
            continue;
        }
        let rem = &stmt[pos..];
        let next = if rem.starts_with(b"true") {
            pos + 4
        } else if rem.starts_with(b"false") {
            pos + 5
        } else if rem.starts_with(b"null") {
            pos + 4
        } else {
            let mut k = pos;
            if stmt[k] == b'-' {
                k += 1;
            }
            let dstart = k;
            while k < stmt.len() && stmt[k].is_ascii_digit() {
                k += 1;
            }
            if k == dstart {
                return false;
            }
            if k < stmt.len() && stmt[k] == b'.' {
                k += 1;
                let fstart = k;
                while k < stmt.len() && stmt[k].is_ascii_digit() {
                    k += 1;
                }
                if k == fstart {
                    return false;
                }
            }
            if k < stmt.len() && matches!(stmt[k], b'e' | b'E') {
                k += 1;
                if k < stmt.len() && matches!(stmt[k], b'+' | b'-') {
                    k += 1;
                }
                let estart = k;
                while k < stmt.len() && stmt[k].is_ascii_digit() {
                    k += 1;
                }
                if k == estart {
                    return false;
                }
            }
            k
        };
        // Require a JSON delimiter, `"`, whitespace, or EOF right after the scalar.
        if next < stmt.len()
            && !stmt[next].is_ascii_whitespace()
            && !matches!(stmt[next], b',' | b'{' | b'}' | b'[' | b']' | b'"')
        {
            return false;
        }
        saw_scalar = true;
        pos = next;
    }
    saw_scalar
}

/// Whether the code a breakout just before `start` begins with, up to the
/// next `quote` byte, has what an executable breakout is made of (`js.rs`:
/// a call or tagged template, an assignment, a computed member, `new`): a
/// `(` or `` ` ``, an `=` that is not part of an operator, `name[`, or the
/// word `new`. Used past the probe caps only, where a statement without
/// them is not inspected (the inspection is reported incomplete) instead of
/// counting as a finding. Each byte is read by one probe: the segments of
/// successive quotes do not overlap.
fn may_execute(input: &[u8], start: usize, quote: u8) -> bool {
    let rest = &input[start.min(input.len())..];
    let seg = &rest[..rest.iter().position(|&b| b == quote).unwrap_or(rest.len())];
    let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || b >= 0x80;
    seg.iter().enumerate().any(|(k, &b)| {
        let prev = k.checked_sub(1).map(|p| seg[p]);
        match b {
            b'(' | b'`' => true,
            b'=' => {
                !matches!(prev, Some(b'=' | b'!' | b'<' | b'>'))
                    && !matches!(seg.get(k + 1), Some(b'=' | b'>'))
            }
            b'[' => prev.is_some_and(word),
            b'n' => {
                seg[k..].starts_with(b"new")
                    && !prev.is_some_and(word)
                    && !seg.get(k + 3).is_some_and(|&c| word(c))
            }
            _ => false,
        }
    })
}

fn try_js_quote_breakout(
    input: &[u8],
    i: usize,
    quote: u8,
    ctx: &'static str,
    cache: &mut BreakoutCommentCache,
    best: &mut Option<Finding>,
    over_budget: &mut bool,
) -> Option<bool> {
    let (first, stmt_full) = strip_js_breakout_delimiter(input, i + 1, cache)?;
    let stmt = stmt_full.trim_ascii_start();
    // Skip empty statements, statements starting immediately with `quote`
    // (`stop_at_quote` yields 0 tokens so no finding is possible — e.g. JSON
    // `"k":"v"` / `["a","b"]`), and pure JSON scalar fields `"k":123,`.
    if stmt.is_empty()
        || stmt.first() == Some(&quote)
        || (quote == b'"'
            && matches!(first, b':' | b',' | b'}' | b']')
            && is_pure_json_scalar_slot(stmt))
    {
        return None;
    }
    let span_end = (i + 1 + stmt_full.len().min(1024)).min(input.len());
    let parsed = crate::js::analyze_breakout(stmt, Some(quote));
    *over_budget |= parsed.over_budget;
    if parsed.is_breakout_executable() {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "xss.js_breakout",
                context: ctx,
                span: i..span_end,
            },
        );
        return Some(true);
    } else if parsed.over_budget && parsed.valid_syntax {
        update_best(
            best,
            Finding {
                tier: Tier::Medium,
                construct: "xss.over_budget",
                context: ctx,
                span: i..span_end,
            },
        );
    } else if first == b'(' && !parsed.valid_syntax && !parsed.over_budget {
        // Parenthetical prose after a quoted term (`"term" (multi word note)`)
        // fails strict JS syntax immediately and must not burn breakout probe budget,
        // up to a fixed cap so `"(//` floods remain strictly O(N).
        const MAX_PAREN_PROSE_SKIPS: usize = 64;
        if cache.paren_skips < MAX_PAREN_PROSE_SKIPS {
            cache.paren_skips += 1;
            return None;
        }
    }
    Some(false)
}

/// Script-body string breakout context: e.g. `';alert(1)//`, `"-alert(1)-"`,
/// `\";alert('XSS');//`, `` `${alert(1)}` ``, and bracket-indexed DOM sinks
/// (`window['alert'](...)`, `parent['eval'](...)`, `window['al'+'ert'](1)`).
/// Uses the real ECMAScript parser in `crate::js` in strict breakout mode so
/// random punctuation noise is rejected by grammar rather than heuristics.
pub(super) fn scan_js_breakout(
    input: &[u8],
    profile: &ByteProfile,
    best: &mut Option<Finding>,
    over_budget: &mut bool,
) {
    const MAX_QUOTE_PROBES: usize = 32;
    const MAX_ESC_QUOTE_PROBES: usize = 8;
    const MAX_TPL_PROBES: usize = 32;
    const TAIL_PROBES: usize = 8;
    // Past the caps above, only statements with what an executable breakout
    // needs ([`may_execute`]) are probed, up to this many more.
    const MAX_EVIDENCE_PROBES: usize = 32;

    for (quote, cls, ctx) in [
        (b'\'', ByteClass::SingleQuote, "js_single"),
        (b'"', ByteClass::DoubleQuote, "js_double"),
        (b'`', ByteClass::Backtick, "js_backtick"),
    ] {
        if !profile.has(cls) {
            continue;
        }
        let mut cache = BreakoutCommentCache::default();
        let mut i = 0usize;
        let mut inspected = 0usize;
        let mut esc_inspected = 0usize;
        let mut matched_high = false;
        let mut hit_cap_at = None;
        let mut esc_hit_cap_at = None;
        let mut evidence_inspected = 0usize;
        let mut esc_evidence_inspected = 0usize;
        while let Some(k) = input.get(i..).and_then(|rest| find_byte(rest, quote)) {
            i += k;
            {
                if is_odd_backslash_escaped(input, i) {
                    // Check a bounded number of backslash-escaped quotes (for
                    // sanitizer-escape breakouts like `\\\";alert(1)//`) without
                    // letting `\";` floods consume the unescaped quote budget.
                    if esc_inspected >= MAX_ESC_QUOTE_PROBES {
                        if esc_hit_cap_at.is_none()
                            && strip_js_breakout_delimiter(input, i + 1, &mut cache).is_some()
                        {
                            // Past the cap, a statement that cannot execute is
                            // not inspected: the inspection is incomplete, and
                            // nothing more (JSON-in-JSON is full of `\":`).
                            *over_budget = true;
                            if may_execute(input, i + 1, quote) {
                                if esc_evidence_inspected >= MAX_EVIDENCE_PROBES {
                                    esc_hit_cap_at = Some(i);
                                } else if let Some(is_high) = try_js_quote_breakout(
                                    input,
                                    i,
                                    quote,
                                    ctx,
                                    &mut cache,
                                    best,
                                    over_budget,
                                ) {
                                    esc_evidence_inspected += 1;
                                    if is_high {
                                        matched_high = true;
                                        break;
                                    }
                                }
                            }
                        }
                    } else if let Some(is_high) =
                        try_js_quote_breakout(input, i, quote, ctx, &mut cache, best, over_budget)
                    {
                        esc_inspected += 1;
                        if is_high {
                            matched_high = true;
                            break;
                        }
                    }
                } else if inspected >= MAX_QUOTE_PROBES {
                    if let Some((first, stmt_full)) =
                        strip_js_breakout_delimiter(input, i + 1, &mut cache)
                    {
                        let stmt = stmt_full.trim_ascii_start();
                        let skip_trivial = stmt.is_empty()
                            || stmt.first() == Some(&quote)
                            || (quote == b'"'
                                && matches!(first, b':' | b',' | b'}' | b']')
                                && is_pure_json_scalar_slot(stmt));
                        if !skip_trivial {
                            *over_budget = true;
                            if may_execute(input, i + 1, quote) {
                                if evidence_inspected >= MAX_EVIDENCE_PROBES {
                                    hit_cap_at = Some(i);
                                    break;
                                }
                                if let Some(is_high) = try_js_quote_breakout(
                                    input,
                                    i,
                                    quote,
                                    ctx,
                                    &mut cache,
                                    best,
                                    over_budget,
                                ) {
                                    evidence_inspected += 1;
                                    if is_high {
                                        matched_high = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                } else if let Some(is_high) =
                    try_js_quote_breakout(input, i, quote, ctx, &mut cache, best, over_budget)
                {
                    inspected += 1;
                    if is_high {
                        matched_high = true;
                        break;
                    }
                }
            }
            i += 1;
        }
        if cache.budget_hit {
            *over_budget = true;
            if !matched_high {
                update_best(
                    best,
                    Finding {
                        tier: Tier::Medium,
                        construct: "xss.over_budget",
                        context: ctx,
                        span: 0..input.len(),
                    },
                );
            }
        }
        if !matched_high && let Some(cap_pos) = hit_cap_at {
            // Probe up to `TAIL_PROBES` trailing unescaped quote candidates in
            // strictly O(N) time by tracking nearest `LineTerminator` and `*/`
            // to the right of `j` as `j` walks backward.
            let mut tail_inspected = 0usize;
            let mut tail_cache = BreakoutCommentCache::default();
            let mut nearest_lt: Option<usize> = None;
            let mut nearest_block_end: Option<usize> = None;
            let mut last_lt_before_block: Option<usize> = None;
            let mut j = input.len();
            while j > cap_pos && tail_inspected < TAIL_PROBES {
                j -= 1;
                if j + 1 < input.len() && input[j] == b'*' && input[j + 1] == b'/' {
                    nearest_block_end = Some(j);
                    last_lt_before_block = None;
                } else if crate::js::js_line_terminator_len(input, j) > 0 {
                    nearest_lt = Some(j);
                    if nearest_block_end.is_some() && last_lt_before_block.is_none() {
                        last_lt_before_block = Some(j);
                    }
                }
                if input[j] == quote && !is_odd_backslash_escaped(input, j) {
                    let seed = j + 1;
                    match nearest_lt {
                        Some(p) if p >= seed => {
                            tail_cache.lt_valid = true;
                            tail_cache.lt_scan_from = seed;
                            tail_cache.next_lt = p;
                            tail_cache.lt_eof = false;
                        }
                        _ => {
                            tail_cache.lt_valid = false;
                            tail_cache.lt_eof = true;
                            tail_cache.lt_eof_from = seed;
                        }
                    }
                    match nearest_block_end {
                        Some(p) if p >= seed => {
                            tail_cache.block_valid = true;
                            tail_cache.block_scan_from = seed;
                            tail_cache.next_block_end = p;
                            tail_cache.next_block_last_lt =
                                last_lt_before_block.filter(|&l| l >= seed);
                            tail_cache.block_eof = false;
                        }
                        _ => {
                            tail_cache.block_valid = false;
                            tail_cache.block_eof = true;
                            tail_cache.block_eof_from = seed;
                        }
                    }
                    if let Some(is_high) = try_js_quote_breakout(
                        input,
                        j,
                        quote,
                        ctx,
                        &mut tail_cache,
                        best,
                        over_budget,
                    ) {
                        tail_inspected += 1;
                        if is_high {
                            matched_high = true;
                            break;
                        }
                    }
                    if tail_cache.budget_hit {
                        *over_budget = true;
                        break;
                    }
                }
            }
            if !matched_high {
                update_best(
                    best,
                    Finding {
                        tier: Tier::Medium,
                        construct: "xss.over_budget",
                        context: ctx,
                        span: cap_pos..input.len(),
                    },
                );
            }
        }
        if !matched_high && let Some(cap_pos) = esc_hit_cap_at {
            // Probe up to `TAIL_PROBES` trailing escaped-quote candidates in
            // strictly O(N) time so `\";a`×8 prefix floods cannot hide
            // `\\\";alert(1)//` or cause quadratic comment rescans.
            let mut tail_inspected = 0usize;
            let mut tail_cache = BreakoutCommentCache::default();
            let mut nearest_lt: Option<usize> = None;
            let mut nearest_block_end: Option<usize> = None;
            let mut last_lt_before_block: Option<usize> = None;
            let mut j = input.len();
            while j > cap_pos && tail_inspected < TAIL_PROBES {
                j -= 1;
                if j + 1 < input.len() && input[j] == b'*' && input[j + 1] == b'/' {
                    nearest_block_end = Some(j);
                    last_lt_before_block = None;
                } else if crate::js::js_line_terminator_len(input, j) > 0 {
                    nearest_lt = Some(j);
                    if nearest_block_end.is_some() && last_lt_before_block.is_none() {
                        last_lt_before_block = Some(j);
                    }
                }
                if input[j] == quote && is_odd_backslash_escaped(input, j) {
                    let seed = j + 1;
                    match nearest_lt {
                        Some(p) if p >= seed => {
                            tail_cache.lt_valid = true;
                            tail_cache.lt_scan_from = seed;
                            tail_cache.next_lt = p;
                            tail_cache.lt_eof = false;
                        }
                        _ => {
                            tail_cache.lt_valid = false;
                            tail_cache.lt_eof = true;
                            tail_cache.lt_eof_from = seed;
                        }
                    }
                    match nearest_block_end {
                        Some(p) if p >= seed => {
                            tail_cache.block_valid = true;
                            tail_cache.block_scan_from = seed;
                            tail_cache.next_block_end = p;
                            tail_cache.next_block_last_lt =
                                last_lt_before_block.filter(|&l| l >= seed);
                            tail_cache.block_eof = false;
                        }
                        _ => {
                            tail_cache.block_valid = false;
                            tail_cache.block_eof = true;
                            tail_cache.block_eof_from = seed;
                        }
                    }
                    if let Some(is_high) = try_js_quote_breakout(
                        input,
                        j,
                        quote,
                        ctx,
                        &mut tail_cache,
                        best,
                        over_budget,
                    ) {
                        tail_inspected += 1;
                        if is_high {
                            matched_high = true;
                            break;
                        }
                    }
                    if tail_cache.budget_hit {
                        *over_budget = true;
                        break;
                    }
                }
            }
            if !matched_high {
                update_best(
                    best,
                    Finding {
                        tier: Tier::Medium,
                        construct: "xss.over_budget",
                        context: ctx,
                        span: cap_pos..input.len(),
                    },
                );
            }
        }
    }

    // Template literal interpolation breakout: `${alert(1)}`, `${({a:1},alert(1))}`, `${1}${alert(1)}`
    if profile.has(ByteClass::Dollar) && profile.has(ByteClass::Brace) {
        let mut search_from = 0usize;
        let mut tpl_hits = 0usize;
        let mut matched_high = false;
        let mut hit_cap_at = None;
        while search_from + 2 < input.len() {
            let Some(rel) = find(&input[search_from..], b"${") else {
                break;
            };
            let pos = search_from + rel;
            if tpl_hits >= MAX_TPL_PROBES {
                *over_budget = true;
                hit_cap_at = Some(pos);
                break;
            }
            let after = &input[pos + 2..];
            tpl_hits += 1;
            let (close_pos, close_ob) = crate::js::find_balanced_template_close(after);
            *over_budget |= close_ob;
            if let Some(end) = close_pos {
                let parsed = crate::js::analyze_breakout(&after[..end], None);
                *over_budget |= parsed.over_budget;
                if parsed.is_breakout_executable() {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "xss.js_breakout",
                            context: "js_template",
                            span: pos..pos + 2 + end + 1,
                        },
                    );
                    matched_high = true;
                    break;
                }
                // An unparsed rest is a finding only while what was parsed is
                // JavaScript, as for a quote breakout: random text full of
                // `${` and `{` (bot-sensor blobs) is not (#158).
                if (close_ob || parsed.over_budget) && parsed.valid_syntax {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::Medium,
                            construct: "xss.over_budget",
                            context: "js_template",
                            span: pos..(pos + 2 + end + 1).min(input.len()),
                        },
                    );
                }
                search_from = pos + 2 + end + 1;
            } else {
                if close_ob && crate::js::analyze_breakout(after, None).valid_syntax {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::Medium,
                            construct: "xss.over_budget",
                            context: "js_template",
                            span: pos..input.len(),
                        },
                    );
                }
                search_from = pos + 2;
            }
        }
        if !matched_high && let Some(cap_pos) = hit_cap_at {
            // Probe up to `TAIL_PROBES` trailing `${...}` occurrences from the end.
            let mut tail_positions = [0usize; TAIL_PROBES];
            let mut tail_count = 0usize;
            let mut k = input.len().saturating_sub(2);
            while k >= cap_pos && tail_count < TAIL_PROBES {
                if &input[k..k + 2] == b"${" {
                    tail_positions[tail_count] = k;
                    tail_count += 1;
                }
                if k == 0 {
                    break;
                }
                k -= 1;
            }
            for &pos in &tail_positions[..tail_count] {
                let after = &input[pos + 2..];
                let (close_pos, close_ob) = crate::js::find_balanced_template_close(after);
                *over_budget |= close_ob;
                if let Some(end) = close_pos {
                    let parsed = crate::js::analyze_breakout(&after[..end], None);
                    *over_budget |= parsed.over_budget;
                    if parsed.is_breakout_executable() {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "xss.js_breakout",
                                context: "js_template",
                                span: pos..pos + 2 + end + 1,
                            },
                        );
                        matched_high = true;
                        break;
                    }
                }
            }
            if !matched_high {
                update_best(
                    best,
                    Finding {
                        tier: Tier::Medium,
                        construct: "xss.over_budget",
                        context: "js_template",
                        span: cap_pos..input.len(),
                    },
                );
            }
        }
    }

    // Bracket-indexed global/DOM execution sinks in a single pass over `[` bytes:
    // `window['alert'](...)`, `window['al'+'ert'](1)`.
    if profile.has(ByteClass::Bracket) && profile.has_alpha() {
        const GLOBAL_ROOTS: &[&[u8]] = &[
            b"window",
            b"parent",
            b"self",
            b"top",
            b"this",
            b"globalThis",
        ];
        let mut i = 3usize;
        while let Some(k) = input.get(i..).and_then(|rest| find_byte(rest, b'[')) {
            i += k;
            {
                let prefix = &input[..i];
                for root in GLOBAL_ROOTS {
                    if prefix.ends_with(root) {
                        let pos = i - root.len();
                        let end = (pos + 256).min(input.len());
                        if crate::js::analyze_breakout(&input[pos..end], None)
                            .is_breakout_executable()
                        {
                            update_best(
                                best,
                                Finding {
                                    tier: Tier::High,
                                    construct: "xss.js_breakout",
                                    context: "js_global",
                                    span: pos..end,
                                },
                            );
                            return;
                        }
                        break;
                    }
                }
            }
            i += 1;
        }
    }

    // Prototype/Function constructor execution gadget (`toString.constructor.prototype...`).
    if profile.has(ByteClass::Dot)
        && profile.has_alpha()
        && contains_ci(input, b".constructor.prototype")
        && js_is_executable(input)
    {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "xss.js_breakout",
                context: "js_constructor",
                span: 0..input.len(),
            },
        );
    }

    // Standalone high-confidence JS XSS payloads:
    // 1. `eval(...)` / `Function(...)` / `new Function(...)` / `new Function`...`` /
    //    `setTimeout('...')` / `setInterval('...')` / `[n].map(alert)` / `Set.constructor`...``
    //    at the start of the value, however long it is.
    let trimmed = input.trim_ascii();
    if trimmed.len() >= 6 {
        let starts_with_exec_sink = (trimmed.len() >= 6
            && trimmed[..4].eq_ignore_ascii_case(b"eval")
            && matches!(trimmed[4], b'(' | b'`'))
            || (trimmed.len() >= 10
                && trimmed.starts_with(b"Function")
                && matches!(trimmed[8], b'(' | b'`'))
            || (trimmed.len() >= 14
                && trimmed.starts_with(b"new ")
                && trimmed[4..].trim_ascii_start().starts_with(b"Function"))
            || (trimmed.len() >= 12
                && (trimmed.starts_with(b"setTimeout(")
                    || trimmed.starts_with(b"setTimeout`")
                    || trimmed.starts_with(b"setInterval(")
                    || trimmed.starts_with(b"setInterval`"))
                && trimmed
                    .iter()
                    .any(|&b| b == b'\'' || b == b'"' || b == b'`'))
            || (trimmed.len() >= 14
                && trimmed.starts_with(b"open(")
                && contains_ci(trimmed, b"script:"))
            || (trimmed.len() >= 8
                && (trimmed.starts_with(b"alert(")
                    || trimmed.starts_with(b"confirm(")
                    || trimmed.starts_with(b"prompt("))
                && trimmed
                    .trim_ascii_end()
                    .last()
                    .is_some_and(|&b| matches!(b, b';' | b'>' | b'"' | b'\'')))
            || (trimmed.starts_with(b"[")
                && profile.has(ByteClass::Dot)
                && profile.has(ByteClass::Paren)
                && (contains_ci(trimmed, b".map(")
                    || contains_ci(trimmed, b".find(")
                    || contains_ci(trimmed, b".filter(")
                    || contains_ci(trimmed, b".findindex(")
                    || contains_ci(trimmed, b".foreach("))
                && (contains_ci(trimmed, b"(alert)")
                    || contains_ci(trimmed, b"(confirm)")
                    || contains_ci(trimmed, b"(prompt)")
                    || contains_ci(trimmed, b"(eval)")))
            // This one matches anywhere, so only in a short value: minified
            // scripts hold it too.
            || (trimmed.len() <= 512
                && profile.has(ByteClass::Dot)
                && ((profile.has(ByteClass::Backtick) && contains_ci(trimmed, b".constructor`"))
                    || (profile.has(ByteClass::Paren)
                        && contains_ci(trimmed, b".constructor(")
                        && trimmed.windows(2).any(|w| w == b")("))));
        if starts_with_exec_sink {
            // Strip a trailing HTML attribute/tag breakout tail (`alert(1);">`) before JS parsing.
            let js_slice =
                if let Some(p) = trimmed.windows(2).position(|w| w == b"\">" || w == b"'>") {
                    &trimmed[..p]
                } else {
                    trimmed
                };
            if crate::js::analyze_breakout(js_slice, None).is_breakout_executable()
                || (js_slice.starts_with(b"[") && js_is_executable(js_slice))
                || (profile.has(ByteClass::Backtick)
                    && (contains_ci(js_slice, b".constructor`")
                        || js_slice.starts_with(b"setTimeout`")
                        || js_slice.starts_with(b"setInterval`")))
                || (js_slice.starts_with(b"open(")
                    && crate::js::analyze_breakout(js_slice, None).valid_syntax)
                || (contains_ci(js_slice, b".constructor(")
                    && js_slice.windows(2).any(|w| w == b")("))
            {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "xss.js_breakout",
                        context: "js_standalone",
                        span: 0..input.len(),
                    },
                );
            }
        }

        // 1b. Standalone DOM location assignment (`document.location='java\tscript:alert(1)'`).
        if profile.has(ByteClass::Equals)
            && profile.has(ByteClass::Colon)
            && (trimmed.starts_with(b"document.location")
                || trimmed.starts_with(b"window.location")
                || trimmed.starts_with(b"location.href"))
            && let Some(eq) = trimmed.iter().position(|&b| b == b'=')
        {
            let rhs = trimmed[eq + 1..].trim_ascii_start();
            let decoded_rhs = if matches!(rhs.first(), Some(b'\'' | b'"' | b'`')) {
                crate::js::decode_js_string(rhs)
            } else {
                rhs.to_vec()
            };
            if check_dangerous_uri(&decoded_rhs).is_some() {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "xss.javascript_uri",
                        context: "js_location",
                        span: 0..input.len(),
                    },
                );
            }
        }

        // 2. Standalone DOM script-element injection (`script=document.createElement('script');...`):
        // require a compact payload with `document.createElement` near the start so legitimate
        // multi-KB analytics/IIFE JS blobs (`pageContent`, `SurveyEngine.addOnload`) do not FP.
        if profile.has(ByteClass::Paren)
            && profile.has(ByteClass::Dot)
            && contains_ci(&trimmed[..trimmed.len().min(64)], b"document.createelement")
            && contains_ci(trimmed, b"script")
            && crate::js::analyze_script(trimmed).is_xss_executable()
        {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "xss.js_breakout",
                    context: "js_dom_script",
                    span: 0..input.len(),
                },
            );
        }
    }

    // 3. Null-byte smuggled JS sink (`/%00alert(1)`, `/%00document.location=1`).
    // Every run of NULs is a candidate, not only the first: a NUL anywhere in
    // front (a file header) must not hide a later one (#158). The candidates
    // stop at the next NUL, so they are disjoint and the pass stays linear.
    if profile.has(ByteClass::Nul) {
        let mut k = 0usize;
        while let Some(off) = input[k..].iter().position(|&b| b == 0) {
            let nul_pos = k + off;
            let mut start = nul_pos;
            while start < input.len() && input[start] == 0 {
                start += 1;
            }
            let after = &input[start..];
            let end = after
                .iter()
                .position(|&b| matches!(b, b'/' | b'\r' | b'\n' | 0))
                .unwrap_or(after.len())
                .min(256);
            let cand = &after[..end];
            if !cand.is_empty() && crate::js::analyze_breakout(cand, None).is_breakout_executable()
            {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "xss.js_breakout",
                        context: "js_nul",
                        span: start - 1..start + end,
                    },
                );
                return;
            }
            k = start + end;
            if k >= input.len() {
                break;
            }
        }
    }
}
