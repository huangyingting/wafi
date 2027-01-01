//! High-precision L1 / L2 detectors.

use super::Hits;
use super::LITERALS;
use super::id;
use super::{FLAG_GO_PANIC, FLAG_PYTHON_TB, SQL_SIGNATURES};
use crate::profile::contains_ci;
use crate::profile::find_ci;
use std::ops::Range;

pub(super) fn probe_is_active(probe: &[u8]) -> bool {
    if probe.contains(&b'<') || contains_ci(probe, b"javascript:") || has_event_handler_attr(probe)
    {
        return true;
    }
    const JS_SINKS: &[&[u8]] = &[
        b"alert(",
        b"prompt(",
        b"confirm(",
        b"eval(",
        b"fetch(",
        b"document.",
        b"function(",
        b"window.",
        b"location.",
        b"import(",
    ];
    JS_SINKS.iter().any(|sink| contains_ci(probe, sink))
}

pub(super) fn has_event_handler_attr(bytes: &[u8]) -> bool {
    let mut from = 0usize;
    while let Some(rel) = find_ci(&bytes[from..], b"on") {
        let pos = from + rel;
        let boundary_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        if boundary_ok {
            let mut j = pos + 2;
            while j < bytes.len() && j - (pos + 2) < 24 && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            if j >= pos + 4 {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'=') {
                    return true;
                }
            }
        }
        from = pos + 2;
    }
    false
}

/// Match a JSON object key (`"key":` or JSON-escaped `\"key\":`) case-insensitively.
pub(super) fn contains_json_key_ci(window: &[u8], first: Option<usize>, key: &[u8]) -> bool {
    let Some(mut from) = first else {
        return false;
    };
    while let Some(rel) = find_ci(&window[from..], key) {
        let pos = from + rel;
        if pos > 0 && window[pos - 1] == b'"' {
            let mut end = pos + key.len();
            while end < window.len() && window[end] == b'\\' {
                end += 1;
            }
            if window.get(end) == Some(&b'"') {
                let mut colon = end + 1;
                while colon < window.len() && window[colon].is_ascii_whitespace() {
                    colon += 1;
                }
                if window.get(colon) == Some(&b':') {
                    return true;
                }
            }
        }
        from = pos + key.len();
    }
    false
}

pub(super) fn json_newline_escape_len(slice: &[u8]) -> usize {
    if slice.len() >= 2 && slice[0] == b'\\' && matches!(slice[1], b'n' | b'r' | b't') {
        return 2;
    }
    if slice.len() >= 6
        && slice[0] == b'\\'
        && matches!(slice[1], b'u' | b'U')
        && &slice[2..5] == b"000"
        && matches!(slice[5], b'a' | b'A' | b'd' | b'D' | b'9')
    {
        return 6;
    }
    0
}

pub(super) fn find_sql_error(hits: &Hits) -> Option<Range<usize>> {
    (0..SQL_SIGNATURES).find_map(|i| hits.at(i).map(|pos| pos..pos + LITERALS[i].len()))
}

/// Multi-frame stack trace detector requiring genuine runtime frame structure (#147).
pub(super) fn find_stack_trace(
    window: &[u8],
    win_base: usize,
    hits: &Hits,
    seen_flags: u32,
    first_java_frame_pos: &mut Option<usize>,
) -> Option<Range<usize>> {
    // Python: `Traceback (most recent call last):` + `File "...", line <N>` (raw or JSON-escaped).
    if (seen_flags & FLAG_PYTHON_TB) != 0
        && let Some(mut from) = hits.at(const { id(b"file ") })
    {
        while let Some(rel) = find_ci(&window[from..], b"file ") {
            let pos = from + rel;
            let after = &window[pos + 5..];
            if after.starts_with(b"\"") || after.starts_with(b"\\\"") {
                let tail = &window[pos..window.len().min(pos + 256)];
                if contains_ci(tail, b"\", line ") || contains_ci(tail, b"\\\", line ") {
                    return Some(pos..(pos + 64).min(window.len()));
                }
            }
            from = pos + 5;
        }
    }
    // PHP: `Fatal error:` / `Parse error:` / `Uncaught Error:` (raw or `html_errors = On`)
    // + ` in /... on line <N>` (raw, JSON `\/`, or `<b>/...</b>`).
    for literal in [
        const { id(b"fatal error:") },
        const { id(b"parse error:") },
        const { id(b"uncaught error:") },
        const { id(b"<b>fatal error</b>:") },
        const { id(b"<b>parse error</b>:") },
        const { id(b"<b>uncaught error</b>:") },
    ] {
        let Some(mut from) = hits.at(literal) else {
            continue;
        };
        let marker = LITERALS[literal];
        while let Some(rel) = find_ci(&window[from..], marker) {
            let pos = from + rel;
            let tail = &window[pos..window.len().min(pos + 320)];
            let has_path = contains_ci(tail, b" in /")
                || contains_ci(tail, b" in \\/")
                || contains_ci(tail, b" in c:\\")
                || contains_ci(tail, b" in <b>/")
                || contains_ci(tail, b" in <b>\\/")
                || contains_ci(tail, b" in <b>c:\\");
            if has_path && contains_ci(tail, b" on line ") {
                return Some(pos..(pos + 96).min(window.len()));
            }
            from = pos + marker.len();
        }
    }
    // Java: >= 2 distinct stack frames `\tat <pkg>.<Cls>(<File>.java:<digits>)`
    // (raw or JSON-escaped `\tat ` / `\nat `), with strictly bounded O(1) per-frame scan.
    let mut idx = if hits.has(const { id(b".java:") }) {
        0
    } else {
        window.len()
    };
    while idx + 8 < window.len() {
        let prefix_len =
            if window[idx..].starts_with(b"\tat ") || window[idx..].starts_with(b"\nat ") {
                4
            } else if window[idx..].starts_with(b"\\tat ") || window[idx..].starts_with(b"\\nat ") {
                5
            } else {
                0
            };
        if prefix_len > 0 {
            let frame_start = idx + prefix_len;
            let limit = window.len().min(frame_start + 200);
            let mut frame_end = frame_start;
            while frame_end < limit {
                let b = window[frame_end];
                if b == b'\n'
                    || b == b'\r'
                    || b == b'"'
                    || (b == b'\\'
                        && frame_end + 1 < limit
                        && matches!(window[frame_end + 1], b'n' | b'r'))
                {
                    break;
                }
                frame_end += 1;
            }
            let frame = &window[frame_start..frame_end];
            if contains_ci(frame, b".java:") {
                let abs_pos = win_base + idx;
                match *first_java_frame_pos {
                    None => *first_java_frame_pos = Some(abs_pos),
                    Some(first) if abs_pos >= first + 12 => {
                        let local_start = first.saturating_sub(win_base).min(idx);
                        return Some(local_start..frame_end);
                    }
                    _ => {}
                }
            }
            idx = frame_end.max(frame_start);
            continue;
        }
        idx += 1;
    }
    // .NET: `Server Error in '/' Application.`
    if let Some(pos) = hits.at(const { id(b"server error in '/' application.") }) {
        return Some(pos..(pos + 32).min(window.len()));
    }
    // Go: `panic:` + `goroutine <N> [running]:`
    if (seen_flags & FLAG_GO_PANIC) != 0
        && let Some(mut from) = hits.at(const { id(b"goroutine ") })
    {
        while let Some(rel) = find_ci(&window[from..], b"goroutine ") {
            let pos = from + rel;
            if contains_ci(&window[pos..window.len().min(pos + 40)], b"[running]:") {
                return Some(pos..(pos + 40).min(window.len()));
            }
            from = pos + 10;
        }
    }
    None
}

/// Strict 7-field `/etc/passwd` (`root:x:0:0:root:/root:/bin/bash`) or `/etc/shadow` check.
/// Returns `(span, is_shadow)` so `/etc/shadow` password hashes are always redacted.
pub(super) fn find_etc_passwd_or_shadow(
    window: &[u8],
    hits: &Hits,
) -> Option<(Range<usize>, bool)> {
    let mut from = hits
        .at(const { id(b"root:x:0:0:") })
        .unwrap_or(window.len());
    while let Some(rel) = find_ci(&window[from..], b"root:x:0:0:") {
        let pos = from + rel;
        let limit = window.len().min(pos + 160);
        let mut line_end = pos;
        while line_end < limit {
            let b = window[line_end];
            if b == b'\n'
                || b == b'\r'
                || b == b'"'
                || (b == b'\\'
                    && line_end + 1 < limit
                    && matches!(window[line_end + 1], b'n' | b'r'))
            {
                break;
            }
            line_end += 1;
        }
        let line = &window[pos..line_end];
        if line.iter().filter(|&&b| b == b':').count() >= 6 && line.contains(&b'/') {
            return Some((pos..line_end, false));
        }
        from = pos + 11;
    }
    if !hits.has(const { id(b"root:$") }) {
        return None;
    }
    for shadow in [
        b"root:$6$".as_slice(),
        b"root:$5$",
        b"root:$y$",
        b"root:$2b$",
        b"root:$2a$",
    ] {
        if let Some(pos) = window.windows(shadow.len()).position(|w| w == shadow) {
            return Some((pos..(pos + 48).min(window.len()), true));
        }
    }
    None
}

/// Uninterpreted server-side source code (`<?php ...`, `<%@ page ... %>`) in response.
pub(super) fn find_raw_source_leak(window: &[u8], hits: &Hits) -> Option<Range<usize>> {
    let mut from = hits.at(const { id(b"<?php") }).unwrap_or(window.len());
    while let Some(rel) = find_ci(&window[from..], b"<?php") {
        let pos = from + rel;
        let after = &window[pos + 5..];
        let sep_len = if after.first().is_some_and(u8::is_ascii_whitespace) {
            1
        } else {
            json_newline_escape_len(after)
        };
        if sep_len > 0 {
            let tail = &window[pos + 5 + sep_len..window.len().min(pos + 5 + 320)];
            let looks_like_code = contains_ci(tail, b"function ")
                || contains_ci(tail, b"$_post")
                || contains_ci(tail, b"$_get")
                || contains_ci(tail, b"require_once")
                || contains_ci(tail, b"include_once")
                || contains_ci(tail, b"mysqli_")
                || contains_ci(tail, b"new pdo(")
                || contains_ci(tail, b"define(");
            if looks_like_code {
                return Some(pos..(pos + 64).min(window.len()));
            }
        }
        from = pos + 5;
    }
    let mut jsp_from = hits.at(const { id(b"<%@ page ") }).unwrap_or(window.len());
    while let Some(rel) = find_ci(&window[jsp_from..], b"<%@ page ") {
        let pos = jsp_from + rel;
        if contains_ci(&window[pos..window.len().min(pos + 160)], b"import=") {
            return Some(pos..(pos + 48).min(window.len()));
        }
        jsp_from = pos + 9;
    }
    None
}

/// PEM private key block with verified Base64 body (raw or JSON-escaped, excluding placeholders).
pub(super) fn find_pem_private_key(window: &[u8]) -> Option<Range<usize>> {
    let mut i = 0usize;
    while i + 27 <= window.len() {
        if &window[i..i + 11] == b"-----BEGIN "
            && let Some(rel_end) = window[i + 11..window.len().min(i + 56)]
                .windows(16)
                .position(|w| w == b"PRIVATE KEY-----")
        {
            let hdr_end = i + 11 + rel_end + 16;
            let raw_body = &window[hdr_end..window.len().min(hdr_end + 192)];
            let mut k = 0usize;
            while k < raw_body.len() {
                if raw_body[k].is_ascii_whitespace() {
                    k += 1;
                } else {
                    let esc = json_newline_escape_len(&raw_body[k..]);
                    if esc > 0 {
                        k += esc;
                    } else {
                        break;
                    }
                }
            }
            let body = &raw_body[k..];
            // Count Base64 chars, tolerating raw CR/LF and JSON escapes (`\n`, `\r`, `\u000a`, `\/`).
            let mut b64_run = 0usize;
            let mut p = 0usize;
            while p < body.len() {
                let b = body[p];
                if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
                    b64_run += 1;
                    p += 1;
                } else if matches!(b, b'\r' | b'\n') {
                    p += 1;
                } else if b == b'\\' && p + 1 < body.len() && body[p + 1] == b'/' {
                    b64_run += 1;
                    p += 2;
                } else {
                    let esc = json_newline_escape_len(&body[p..]);
                    if esc > 0 {
                        p += esc;
                    } else {
                        break;
                    }
                }
            }
            let key_end = find_ci(body, b"-----end")
                .or_else(|| body.iter().position(|&b| b == b'"'))
                .unwrap_or(body.len());
            let key_payload = &body[..key_end];
            let is_placeholder = contains_ci(key_payload, b"your_")
                || contains_ci(key_payload, b"example")
                || contains_ci(key_payload, b"...");
            if !is_placeholder
                && (b64_run >= 32 || contains_ci(key_payload, b"proc-type: 4,encrypted"))
            {
                return Some(i..hdr_end);
            }
            i = hdr_end;
            continue;
        }
        i += 1;
    }
    None
}

/// Shannon entropy in scaled hundredths of bits/byte (e.g. `300` == `3.00` bits/byte).
pub(super) fn shannon_entropy_x100(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    (ent * 100.0) as u32
}

pub(super) fn is_placeholder_secret(token: &[u8]) -> bool {
    contains_ci(token, b"example")
        || contains_ci(token, b"000000")
        || contains_ci(token, b"111111")
        || contains_ci(token, b"xxxxxx")
        || contains_ci(token, b"abcdef")
        || contains_ci(token, b"yourkey")
        || contains_ci(token, b"dummy")
        || contains_ci(token, b"testkey")
}

#[inline]
pub(super) fn is_token_boundary(b: Option<&u8>) -> bool {
    b.is_none_or(|&c| !(c.is_ascii_alphanumeric() || c == b'_'))
}

/// High-entropy cloud/platform API credentials & credential-bearing DB URIs.
pub(super) fn find_cloud_secret(
    window: &[u8],
    starts: &[u32],
) -> Option<(&'static str, Range<usize>)> {
    // Every branch needs a prefix that starts where it judges.
    for &start in starts {
        let i = start as usize;
        let b = window[i];
        // AWS Access Key ID: `AKIA` / `ASIA` + 16 uppercase alphanumerics.
        if (b == b'A')
            && i + 20 <= window.len()
            && (&window[i..i + 4] == b"AKIA" || &window[i..i + 4] == b"ASIA")
            && is_token_boundary(i.checked_sub(1).and_then(|p| window.get(p)))
            && is_token_boundary(window.get(i + 20))
        {
            let tok = &window[i..i + 20];
            if tok[4..]
                .iter()
                .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit())
                && !is_placeholder_secret(tok)
                && shannon_entropy_x100(&tok[4..]) >= 280
            {
                return Some(("resp.cloud_secret", i..i + 20));
            }
        }
        // GitHub tokens: `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 36 alnum, or `github_pat_`.
        if b == b'g' && is_token_boundary(i.checked_sub(1).and_then(|p| window.get(p))) {
            if i + 40 <= window.len()
                && matches!(
                    &window[i..i + 4],
                    b"ghp_" | b"gho_" | b"ghu_" | b"ghs_" | b"ghr_"
                )
                && is_token_boundary(window.get(i + 40))
            {
                let tok = &window[i..i + 40];
                if tok[4..].iter().all(u8::is_ascii_alphanumeric)
                    && !is_placeholder_secret(tok)
                    && shannon_entropy_x100(&tok[4..]) >= 300
                {
                    return Some(("resp.cloud_secret", i..i + 40));
                }
            } else if i + 33 <= window.len() && &window[i..i + 11] == b"github_pat_" {
                let mut end = i + 11;
                while end < window.len()
                    && (window[end].is_ascii_alphanumeric() || window[end] == b'_')
                {
                    end += 1;
                }
                let tok = &window[i..end];
                if tok.len() >= 33
                    && !is_placeholder_secret(tok)
                    && shannon_entropy_x100(&tok[11..]) >= 300
                {
                    return Some(("resp.cloud_secret", i..end));
                }
            }
        }
        // Stripe live keys: `sk_live_` / `rk_live_` + >= 24 alnum.
        if matches!(b, b's' | b'r')
            && i + 32 <= window.len()
            && (&window[i..i + 8] == b"sk_live_" || &window[i..i + 8] == b"rk_live_")
            && is_token_boundary(i.checked_sub(1).and_then(|p| window.get(p)))
        {
            let mut end = i + 8;
            while end < window.len() && window[end].is_ascii_alphanumeric() {
                end += 1;
            }
            let tok = &window[i..end];
            if tok.len() >= 32
                && !is_placeholder_secret(tok)
                && shannon_entropy_x100(&tok[8..]) >= 300
            {
                return Some(("resp.cloud_secret", i..end));
            }
        }
        // GCP API key: `AIza` + 35 `[0-9A-Za-z_-]`.
        if b == b'A'
            && i + 39 <= window.len()
            && &window[i..i + 4] == b"AIza"
            && is_token_boundary(i.checked_sub(1).and_then(|p| window.get(p)))
            && is_token_boundary(window.get(i + 39))
        {
            let tok = &window[i..i + 39];
            if tok[4..]
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                && !is_placeholder_secret(tok)
                && shannon_entropy_x100(&tok[4..]) >= 300
            {
                return Some(("resp.cloud_secret", i..i + 39));
            }
        }
        // Credential-bearing database URI (`postgres://user:secret@host`, `mysql://...`, `mongodb://...`, `redis://...`),
        // including RFC 8259 / PHP `json_encode` escaped `:\/\/`.
        let sep_len = if b == b':' && window[i..].starts_with(b"://") {
            3
        } else if b == b':' && window[i..].starts_with(b":\\/\\/") {
            5
        } else {
            0
        };
        if sep_len > 0 {
            let mut s = i;
            while s > 0
                && i - s < 14
                && (window[s - 1].is_ascii_alphabetic() || window[s - 1] == b'+')
            {
                s -= 1;
            }
            let scheme = &window[s..i];
            if scheme.eq_ignore_ascii_case(b"postgres")
                || scheme.eq_ignore_ascii_case(b"postgresql")
                || scheme.eq_ignore_ascii_case(b"mysql")
                || scheme.eq_ignore_ascii_case(b"mongodb")
                || scheme.eq_ignore_ascii_case(b"mongodb+srv")
                || scheme.eq_ignore_ascii_case(b"redis")
            {
                let auth_start = i + sep_len;
                let auth_end = window[auth_start..window.len().min(auth_start + 160)]
                    .iter()
                    .position(|&c| {
                        c.is_ascii_whitespace()
                            || matches!(c, b'"' | b'\'' | b'<' | b'>' | b'/' | b')' | b'\\')
                    })
                    .map(|r| auth_start + r)
                    .unwrap_or(window.len().min(auth_start + 160));
                let auth = &window[auth_start..auth_end];
                if let Some(at) = auth.iter().rposition(|&c| c == b'@')
                    && let Some(colon) = auth[..at].iter().position(|&c| c == b':')
                {
                    let pass = &auth[colon + 1..at];
                    let host = &auth[at + 1..];
                    let is_dummy = pass.eq_ignore_ascii_case(b"password")
                        || pass.eq_ignore_ascii_case(b"pass")
                        || pass.eq_ignore_ascii_case(b"secret")
                        || pass.eq_ignore_ascii_case(b"root")
                        || host.starts_with(b"localhost")
                        || is_placeholder_secret(pass);
                    if pass.len() >= 6
                        && host.len() >= 3
                        && !is_dummy
                        && shannon_entropy_x100(pass) >= 240
                    {
                        return Some(("resp.db_credential_uri", s..auth_end));
                    }
                }
            }
        }
    }
    None
}

pub(super) fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = (d - b'0') as u32;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

pub(super) fn known_card_bin(digits: &[u8]) -> bool {
    match digits.len() {
        15 => digits.starts_with(b"34") || digits.starts_with(b"37"), // Amex
        16 => {
            let prefix4 = ((digits[0] - b'0') as u16) * 1000
                + ((digits[1] - b'0') as u16) * 100
                + ((digits[2] - b'0') as u16) * 10
                + ((digits[3] - b'0') as u16);
            digits[0] == b'4' // Visa
                || (digits[0] == b'5' && matches!(digits[1], b'1'..=b'5')) // MC 51-55
                || (2221..=2720).contains(&prefix4) // MC 2-series
                || digits.starts_with(b"6011")
                || digits.starts_with(b"65")
                || digits.starts_with(b"62") // UnionPay
        }
        _ => false,
    }
}

/// Context-anchored credit card PAN detection (#147: prevents 10% Luhn collisions on order IDs).
pub(super) fn find_context_anchored_card(window: &[u8]) -> Option<Range<usize>> {
    const CARD_CONTEXT: &[&[u8]] = &[
        b"card",
        b"pan",
        b"credit",
        b"visa",
        b"mastercard",
        b"amex",
        b"cvv",
        b"expir",
    ];
    let mut i = 0usize;
    while i + 15 <= window.len() {
        if window[i].is_ascii_digit() && (i == 0 || !window[i - 1].is_ascii_digit()) {
            let mut digits = [0u8; 20];
            let mut dlen = 0usize;
            let mut groups = 1usize;
            let mut first_sep_pos = None;
            let mut j = i;
            while j < window.len() && dlen < 20 {
                if window[j].is_ascii_digit() {
                    digits[dlen] = window[j];
                    dlen += 1;
                    j += 1;
                } else if matches!(window[j], b'-' | b' ')
                    && j + 1 < window.len()
                    && window[j + 1].is_ascii_digit()
                    && ((dlen > 0 && dlen.is_multiple_of(4))
                        || (dlen == 10 && (digits[..2] == *b"34" || digits[..2] == *b"37")))
                {
                    if first_sep_pos.is_none() {
                        first_sep_pos = Some(j);
                    }
                    groups += 1;
                    j += 1;
                } else {
                    break;
                }
            }
            let right_ok = window.get(j).is_none_or(|c| !c.is_ascii_digit());
            if right_ok
                && matches!(dlen, 15 | 16)
                && known_card_bin(&digits[..dlen])
                && luhn_valid(&digits[..dlen])
            {
                let formatted_4x4 = dlen == 16 && groups == 4;
                let ctx_start = i.saturating_sub(64);
                let ctx_end = (j + 64).min(window.len());
                let ctx = &window[ctx_start..ctx_end];
                let has_ctx = CARD_CONTEXT.iter().any(|kw| contains_ci(ctx, kw));
                if formatted_4x4 || has_ctx {
                    return Some(i..j);
                }
            }
            // On multi-group failure (e.g. `2026 4532-0151-1283-0366`), step only past
            // the first digit group so a following PAN is not skipped.
            i = first_sep_pos.map_or(j, |sep| sep + 1);
            continue;
        }
        i += 1;
    }
    None
}

/// Context-anchored 18-char Chinese Resident ID (ISO 7064 MOD 11-2 + valid date + context).
pub(super) fn find_context_anchored_cn_id(window: &[u8]) -> Option<Range<usize>> {
    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECK: [u8; 11] = *b"10X98765432";
    const ID_CONTEXT: &[&[u8]] = &[
        b"id_card",
        b"idcard",
        b"id_no",
        b"identity",
        b"citizen",
        b"sfz",
        "身份证".as_bytes(),
    ];

    let mut i = 0usize;
    while i + 18 <= window.len() {
        if matches!(window[i], b'1'..=b'8')
            && (i == 0 || !window[i - 1].is_ascii_alphanumeric())
            && window
                .get(i + 18)
                .is_none_or(|c| !c.is_ascii_alphanumeric())
        {
            let cand = &window[i..i + 18];
            let digits_ok = cand[..17].iter().all(u8::is_ascii_digit)
                && (cand[17].is_ascii_digit() || matches!(cand[17], b'X' | b'x'));
            if digits_ok {
                let year = ((cand[6] - b'0') as u32) * 1000
                    + ((cand[7] - b'0') as u32) * 100
                    + ((cand[8] - b'0') as u32) * 10
                    + ((cand[9] - b'0') as u32);
                let month = (cand[10] - b'0') * 10 + (cand[11] - b'0');
                let day = (cand[12] - b'0') * 10 + (cand[13] - b'0');
                if (1900..=2029).contains(&year)
                    && (1..=12).contains(&month)
                    && (1..=31).contains(&day)
                {
                    let sum: u32 = cand[..17]
                        .iter()
                        .zip(WEIGHTS.iter())
                        .map(|(&b, &w)| ((b - b'0') as u32) * w)
                        .sum();
                    if cand[17].to_ascii_uppercase() == CHECK[(sum % 11) as usize] {
                        let ctx = &window[i.saturating_sub(64)..(i + 82).min(window.len())];
                        if ID_CONTEXT.iter().any(|kw| contains_ci(ctx, kw)) {
                            return Some(i..i + 18);
                        }
                    }
                }
            }
            i += 18;
            continue;
        }
        i += 1;
    }
    None
}

/// L2 RCE command-output confirmation (`uid=0(root) gid=0(root)`, `uname -a`, `ipconfig`).
pub(super) fn find_rce_command_echo(window: &[u8]) -> Option<Range<usize>> {
    // POSIX `id`: `uid=<digits>(<user>) gid=<digits>(<group>)`
    let mut uid_from = 0usize;
    while let Some(rel) = find_ci(&window[uid_from..], b"uid=") {
        let pos = uid_from + rel;
        let tail = &window[pos..window.len().min(pos + 96)];
        if tail.len() >= 14
            && tail[4].is_ascii_digit()
            && tail.contains(&b'(')
            && contains_ci(tail, b") gid=")
        {
            return Some(pos..(pos + 40).min(window.len()));
        }
        uid_from = pos + 4;
    }
    // Windows `ipconfig` / `dir`
    let mut ip_from = 0usize;
    while let Some(rel) = find_ci(&window[ip_from..], b"windows ip configuration") {
        let pos = ip_from + rel;
        if contains_ci(&window[pos..window.len().min(pos + 320)], b"ipv4 address") {
            return Some(pos..(pos + 48).min(window.len()));
        }
        ip_from = pos + 24;
    }
    if let Some(pos) = find_ci(window, b"volume serial number is ") {
        return Some(pos..(pos + 36).min(window.len()));
    }
    None
}
