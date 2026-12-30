//! Strict RFC 8259 JSON and XML redactors for clean audit-log bodies.
//!
//! Any malformed, non-standard, DTD-containing, or overly nested body returns
//! `Err(())` so `redact.rs` fails closed to whole-body `[REDACTED]`.

use super::redact::{
    fold_key, parse_u16_hex, unescape_json_string, SanitiseArgMatcher, MAX_REDACT_DEPTH,
};

fn build_xml_suffix(
    stack: &[(String, String, bool)],
    use_full: bool,
    leaves: &[&str],
    matcher: &SanitiseArgMatcher,
) -> String {
    let max_bytes = matcher.max_raw_suffix_bytes();
    let max_segs = matcher.max_dots + 1;
    let mut rev_segs: Vec<&str> = Vec::with_capacity(max_segs);
    let mut total = 0usize;
    let mut reached_root = true;
    for &leaf in leaves.iter().rev() {
        if rev_segs.len() >= max_segs {
            reached_root = false;
            break;
        }
        let added = if rev_segs.is_empty() {
            leaf.len()
        } else {
            1 + leaf.len()
        };
        if total + added > max_bytes {
            if rev_segs.is_empty() {
                return String::new();
            }
            reached_root = false;
            break;
        }
        rev_segs.push(leaf);
        total += added;
    }
    if rev_segs.is_empty() {
        return String::new();
    }
    if reached_root {
        for entry in stack.iter().rev() {
            if rev_segs.len() >= max_segs {
                reached_root = false;
                break;
            }
            let seg = if use_full {
                entry.0.as_str()
            } else {
                entry.1.as_str()
            };
            if total + 1 + seg.len() > max_bytes {
                reached_root = false;
                break;
            }
            rev_segs.push(seg);
            total += 1 + seg.len();
        }
    }
    if matcher.has_xml_alias && reached_root && rev_segs.len() < max_segs && total + 4 <= max_bytes
    {
        rev_segs.push("xml");
        total += 4;
    }
    let mut out = String::with_capacity(total);
    for (idx, seg) in rev_segs.into_iter().rev().enumerate() {
        if idx > 0 {
            out.push('.');
        }
        out.push_str(seg);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn xml_attr_matches(
    elem_masked: bool,
    attr_name: &str,
    attr_local: &str,
    full_tag: &str,
    local_tag: &str,
    prefixed_ancestors: usize,
    stack: &[(String, String, bool)],
    matcher: &SanitiseArgMatcher,
    max_bytes: usize,
) -> bool {
    let mut attr_matched = elem_masked;
    if !attr_matched && attr_local.len() <= max_bytes {
        attr_matched = matcher.matches(attr_local)
            || (attr_local.len() < max_bytes && matcher.matches(&format!("@{attr_local}")));
    }
    if !attr_matched && attr_name != attr_local && attr_name.len() <= max_bytes {
        attr_matched = matcher.matches(attr_name)
            || (attr_name.len() < max_bytes && matcher.matches(&format!("@{attr_name}")));
    }
    if !attr_matched && matcher.max_dots > 0 {
        if local_tag.len() + 1 + attr_local.len() <= max_bytes {
            let p1 = build_xml_suffix(stack, false, &[local_tag, attr_local], matcher);
            attr_matched = !p1.is_empty() && matcher.matches(&p1);
            if !attr_matched && local_tag.len() + 2 + attr_local.len() <= max_bytes {
                let at_attr = format!("@{attr_local}");
                let p2 = build_xml_suffix(stack, false, &[local_tag, &at_attr], matcher);
                attr_matched = !p2.is_empty() && matcher.matches(&p2);
            }
        }
        if !attr_matched
            && (prefixed_ancestors > 0 || full_tag != local_tag || attr_name != attr_local)
            && full_tag.len() + 1 + attr_name.len() <= max_bytes
        {
            let p1 = build_xml_suffix(stack, true, &[full_tag, attr_name], matcher);
            attr_matched = !p1.is_empty() && matcher.matches(&p1);
            if !attr_matched && full_tag.len() + 2 + attr_name.len() <= max_bytes {
                let at_attr = format!("@{attr_name}");
                let p2 = build_xml_suffix(stack, true, &[full_tag, &at_attr], matcher);
                attr_matched = !p2.is_empty() && matcher.matches(&p2);
            }
        }
    }
    attr_matched
}

/// Strict XML redactor supporting UTF-8/ASCII and wide UTF-16/UTF-32 bodies.
/// Returns `Err(())` (triggering fail-closed `REDACTED_BODY`) on `<!DOCTYPE` /
/// DTD declarations, unclosed comments/CDATA/PIs/tags, unquoted or unclosed
/// attributes, NUL bytes, mismatched tags, or depth > `MAX_REDACT_DEPTH`.
pub(super) fn mask_xml_args(
    raw: &[u8],
    content_types: &[String],
    matcher: &SanitiseArgMatcher,
) -> Result<Vec<u8>, ()> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if let Some((decoded, spans)) = crate::variables::decode_xml_wide_with_spans(raw, content_types)
    {
        let masked_decoded = mask_xml_args_ascii_strict(&decoded, matcher)?;
        let mut out = raw.to_vec();
        let out_len = out.len();
        for (idx, (&orig, &m)) in decoded.iter().zip(masked_decoded.iter()).enumerate() {
            if m != orig {
                if let Some(&(rs, re)) = spans.get(idx) {
                    for b in &mut out[rs..re.min(out_len)] {
                        *b = b'*';
                    }
                }
            }
        }
        return Ok(out);
    }
    mask_xml_args_ascii_strict(raw, matcher)
}

fn mask_xml_args_ascii_strict(raw: &[u8], matcher: &SanitiseArgMatcher) -> Result<Vec<u8>, ()> {
    if raw.contains(&0) {
        return Err(());
    }
    let mut out = raw.to_vec();
    let mut stack: Vec<(String, String, bool)> = Vec::new();
    let mut prefixed_ancestors: usize = 0;
    let mut saw_root = false;
    let max_bytes = matcher.max_raw_suffix_bytes();
    let mut i = if out.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    while i < out.len() {
        if out[i] == b'<' {
            if out[i..].starts_with(b"<!--") {
                let rel = wafi_common::find::sub(&out[i + 4..], b"-->").ok_or(())?;
                if wafi_common::find::sub(&out[i + 4..i + 4 + rel], b"--").is_some() {
                    return Err(());
                }
                i = i + 4 + rel + 3;
                continue;
            }
            if out[i..].starts_with(b"<![CDATA[") {
                if stack.is_empty() {
                    return Err(());
                }
                let content_start = i + 9;
                let rel = wafi_common::find::sub(&out[content_start..], b"]]>").ok_or(())?;
                let content_end = content_start + rel;
                if stack.last().is_some_and(|(_, _, masked)| *masked) {
                    for b in &mut out[content_start..content_end] {
                        *b = b'*';
                    }
                }
                i = content_end + 3;
                continue;
            }
            if out[i..].starts_with(b"<?") {
                let rel = wafi_common::find::sub(&out[i + 2..], b"?>").ok_or(())?;
                if wafi_common::find::byte(b'<', &out[i + 2..i + 2 + rel]).is_some() {
                    return Err(());
                }
                i = i + 2 + rel + 2;
                continue;
            }
            if out[i..].starts_with(b"<!") {
                return Err(());
            }

            let is_close = out.get(i + 1) == Some(&b'/');
            let name_start = if is_close { i + 2 } else { i + 1 };
            let mut j = name_start;
            while j < out.len()
                && !matches!(out[j], b'>' | b'/' | b'<' | b' ' | b'\t' | b'\r' | b'\n')
            {
                j += 1;
            }
            if j == name_start || out.get(j) == Some(&b'<') {
                return Err(());
            }
            let full_tag = fold_key(&String::from_utf8_lossy(&out[name_start..j]));
            let local_tag = full_tag
                .rsplit_once(':')
                .map_or(full_tag.as_str(), |(_, local)| local)
                .to_string();

            if is_close {
                let mut tag_end = j;
                while tag_end < out.len() && out[tag_end].is_ascii_whitespace() {
                    tag_end += 1;
                }
                if out.get(tag_end) != Some(&b'>') {
                    return Err(());
                }
                let (popped_full, popped_local, _) = stack.pop().ok_or(())?;
                if popped_full != full_tag {
                    return Err(());
                }
                if popped_full != popped_local {
                    prefixed_ancestors = prefixed_ancestors.saturating_sub(1);
                }
                i = tag_end + 1;
                continue;
            }

            if stack.is_empty() {
                if saw_root {
                    return Err(());
                }
                saw_root = true;
            }

            let parent_masked = stack.last().is_some_and(|(_, _, masked)| *masked);
            let elem_masked = if matcher.is_empty() {
                false
            } else if parent_masked {
                true
            } else {
                let elem_path = build_xml_suffix(&stack, false, &[&local_tag], matcher);
                let full_elem_path = build_xml_suffix(&stack, true, &[&full_tag], matcher);
                (local_tag.len() <= max_bytes && matcher.matches(&local_tag))
                    || (!elem_path.is_empty() && matcher.matches(&elem_path))
                    || (!full_elem_path.is_empty()
                        && full_elem_path != elem_path
                        && matcher.matches(&full_elem_path))
            };

            let mut tag_end = j;
            let mut self_closing = false;
            loop {
                while tag_end < out.len() && out[tag_end].is_ascii_whitespace() {
                    tag_end += 1;
                }
                match out.get(tag_end).copied() {
                    Some(b'>') => break,
                    Some(b'/') => {
                        if out.get(tag_end + 1) != Some(&b'>') {
                            return Err(());
                        }
                        self_closing = true;
                        tag_end += 1;
                        break;
                    }
                    None | Some(b'<') => return Err(()),
                    Some(_) => {
                        let attr_start = tag_end;
                        while tag_end < out.len()
                            && !matches!(
                                out[tag_end],
                                b'=' | b'>' | b'/' | b'<' | b' ' | b'\t' | b'\r' | b'\n'
                            )
                        {
                            tag_end += 1;
                        }
                        if tag_end == attr_start {
                            return Err(());
                        }
                        let attr_name =
                            fold_key(&String::from_utf8_lossy(&out[attr_start..tag_end]));
                        let attr_local = attr_name
                            .rsplit_once(':')
                            .map_or(attr_name.as_str(), |(_, local)| local);
                        while tag_end < out.len() && out[tag_end].is_ascii_whitespace() {
                            tag_end += 1;
                        }
                        if out.get(tag_end) != Some(&b'=') {
                            return Err(());
                        }
                        tag_end += 1;
                        while tag_end < out.len() && out[tag_end].is_ascii_whitespace() {
                            tag_end += 1;
                        }
                        let q = match out.get(tag_end).copied() {
                            Some(b'"' | b'\'') => out[tag_end],
                            _ => return Err(()),
                        };
                        let val_start = tag_end + 1;
                        let rel = wafi_common::find::byte(q, &out[val_start..]).ok_or(())?;
                        let val_end = val_start + rel;
                        if wafi_common::find::byte(b'<', &out[val_start..val_end]).is_some() {
                            return Err(());
                        }
                        if !matcher.is_empty()
                            && xml_attr_matches(
                                elem_masked,
                                &attr_name,
                                attr_local,
                                &full_tag,
                                &local_tag,
                                prefixed_ancestors,
                                &stack,
                                matcher,
                                max_bytes,
                            )
                        {
                            for b in &mut out[val_start..val_end] {
                                *b = b'*';
                            }
                        }
                        tag_end = val_end + 1;
                    }
                }
            }
            if !self_closing {
                if stack.len() >= MAX_REDACT_DEPTH {
                    return Err(());
                }
                if full_tag != local_tag {
                    prefixed_ancestors += 1;
                }
                stack.push((full_tag, local_tag, elem_masked));
            }
            i = tag_end + 1;
        } else {
            let text_start = i;
            let text_end =
                wafi_common::find::byte(b'<', &out[i..]).map_or(out.len(), |rel| i + rel);
            if stack.is_empty()
                && !out[text_start..text_end]
                    .iter()
                    .all(u8::is_ascii_whitespace)
            {
                return Err(());
            }
            if stack.last().is_some_and(|(_, _, masked)| *masked) {
                for b in &mut out[text_start..text_end] {
                    if !b.is_ascii_whitespace() {
                        *b = b'*';
                    }
                }
            }
            i = text_end;
        }
    }
    if !stack.is_empty() || !saw_root {
        return Err(());
    }
    Ok(out)
}

/// Strict RFC 8259 JSON redactor. Returns `Err(())` (triggering fail-closed
/// `REDACTED_BODY`) on any non-standard syntax, trailing tokens/NDJSON,
/// unescaped controls, invalid escapes, or depth > `MAX_REDACT_DEPTH`.
pub(super) fn mask_json_args(raw: &[u8], matcher: &SanitiseArgMatcher) -> Result<Vec<u8>, ()> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = raw.to_vec();
    let start = if out.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let mut path = String::from("json");
    let mut v2 = crate::variables::V2Names::default();
    let mut scratch = String::new();
    match mask_json_value(
        &mut out,
        start,
        &mut path,
        &mut v2,
        &mut scratch,
        matcher,
        false,
        0,
    ) {
        Some(end) if skip_json_ws(&out, end) == out.len() => Ok(out),
        _ => Err(()),
    }
}

fn matches_v2_suffix(
    v2: &crate::variables::V2Names,
    matcher: &SanitiseArgMatcher,
    buf: &mut String,
) -> bool {
    if matcher.is_empty() {
        return false;
    }
    let stack = v2.stack();
    let extra_for_array = if !matcher.single_array_targets.is_empty()
        && stack.first().map(std::rc::Rc::as_ref) == Some("array")
    {
        1
    } else {
        0
    };
    let max_segs = matcher.max_dots + 1 + extra_for_array;
    let max_bytes = matcher
        .max_raw_suffix_bytes()
        .saturating_add(extra_for_array * 6);
    let key = v2.current.as_deref().unwrap_or("");
    if key.len() > max_bytes {
        return false;
    }
    if !key.is_empty() && matcher.matches(key) {
        return true;
    }
    if stack.is_empty() {
        return false;
    }
    let mut rev_segs: Vec<&str> = Vec::with_capacity(max_segs);
    if !key.is_empty() {
        rev_segs.push(key);
    }
    let mut total = key.len();
    for seg in stack.iter().rev() {
        if rev_segs.len() >= max_segs {
            break;
        }
        let added = if rev_segs.is_empty() {
            seg.len()
        } else {
            1 + seg.len()
        };
        if total + added > max_bytes {
            break;
        }
        rev_segs.push(seg.as_ref());
        total += added;
    }
    if rev_segs.is_empty() {
        return false;
    }
    buf.clear();
    for (i, seg) in rev_segs.into_iter().rev().enumerate() {
        if i > 0 {
            buf.push('.');
        }
        buf.push_str(seg);
    }
    matcher.matches(buf)
}

pub(super) fn skip_json_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn bounded_dotted_suffix<'a>(path: &'a str, matcher: &SanitiseArgMatcher) -> &'a str {
    let max_bytes = matcher.max_raw_suffix_bytes();
    let max_dots = matcher.max_dots;
    let bytes = path.as_bytes();
    let mut dots_seen = 0usize;
    let mut start = bytes.len();
    let min_pos = bytes.len().saturating_sub(max_bytes);
    let mut pos = bytes.len();
    while pos > min_pos {
        pos -= 1;
        if bytes[pos] == b'.' {
            start = pos + 1;
            if dots_seen == max_dots {
                return &path[start..];
            }
            dots_seen += 1;
        }
    }
    if min_pos == 0 {
        path
    } else if start < bytes.len() {
        &path[start..]
    } else {
        ""
    }
}

#[allow(clippy::too_many_arguments)]
fn mask_json_value(
    out: &mut [u8],
    pos: usize,
    path: &mut String,
    v2: &mut crate::variables::V2Names,
    scratch: &mut String,
    matcher: &SanitiseArgMatcher,
    mask_all: bool,
    depth: usize,
) -> Option<usize> {
    if depth > MAX_REDACT_DEPTH {
        return None;
    }
    let i = skip_json_ws(out, pos);
    let b = *out.get(i)?;
    match b {
        b'"' => {
            let end = find_json_string_end(out, i + 1)?;
            if mask_all {
                for slot in &mut out[i + 1..end] {
                    *slot = b'*';
                }
            }
            Some(end + 1)
        }
        b'{' => {
            let mut cur = skip_json_ws(out, i + 1);
            if out.get(cur) == Some(&b'}') {
                return Some(cur + 1);
            }
            let pushed = v2.start_map();
            let map_mask_all = mask_all || (pushed && matches_v2_suffix(v2, matcher, scratch));
            let res = loop {
                cur = skip_json_ws(out, cur);
                if out.get(cur) != Some(&b'"') {
                    break None;
                }
                let Some(key_end) = find_json_string_end(out, cur + 1) else {
                    break None;
                };
                let leaf_folded = fold_key(&unescape_json_string(&out[cur + 1..key_end]));
                let saved_len = path.len();
                path.push('.');
                path.push_str(&leaf_folded);
                let matched = if matcher.is_empty() {
                    false
                } else {
                    let leaf_matched = !map_mask_all && matcher.matches(&leaf_folded);
                    let nul_suffix_matched = !map_mask_all
                        && !leaf_matched
                        && wafi_common::find::byte(0, leaf_folded.as_bytes()).is_some_and(
                            |nul_pos| {
                                let suffix = bounded_dotted_suffix(
                                    &path[..saved_len + 1 + nul_pos],
                                    matcher,
                                );
                                !suffix.is_empty() && matcher.matches(suffix)
                            },
                        );
                    v2.current = Some(std::rc::Rc::from(leaf_folded));
                    map_mask_all
                        || leaf_matched
                        || nul_suffix_matched
                        || {
                            let suffix = bounded_dotted_suffix(path.as_str(), matcher);
                            !suffix.is_empty() && matcher.matches(suffix)
                        }
                        || matches_v2_suffix(v2, matcher, scratch)
                };

                cur = skip_json_ws(out, key_end + 1);
                if out.get(cur) != Some(&b':') {
                    path.truncate(saved_len);
                    break None;
                }
                let next =
                    mask_json_value(out, cur + 1, path, v2, scratch, matcher, matched, depth + 1);
                path.truncate(saved_len);
                let Some(next_pos) = next else {
                    break None;
                };
                cur = skip_json_ws(out, next_pos);
                match out.get(cur) {
                    Some(&b',') => cur += 1,
                    Some(&b'}') => break Some(cur + 1),
                    _ => break None,
                }
            };
            if pushed {
                v2.end();
            }
            res
        }
        b'[' => {
            let mut cur = skip_json_ws(out, i + 1);
            if out.get(cur) == Some(&b']') {
                return Some(cur + 1);
            }
            v2.start_array();
            let array_mask_all = mask_all || matches_v2_suffix(v2, matcher, scratch);
            let mut idx = 0usize;
            let res = loop {
                cur = skip_json_ws(out, cur);
                let saved_len = path.len();
                {
                    use std::fmt::Write;
                    let _ = write!(path, ".{idx}");
                }
                let matched = if matcher.is_empty() {
                    false
                } else {
                    array_mask_all || {
                        let suffix = bounded_dotted_suffix(path.as_str(), matcher);
                        !suffix.is_empty() && matcher.matches(suffix)
                    }
                };
                let next =
                    mask_json_value(out, cur, path, v2, scratch, matcher, matched, depth + 1);
                path.truncate(saved_len);
                let Some(next_pos) = next else {
                    break None;
                };
                cur = skip_json_ws(out, next_pos);
                idx += 1;
                match out.get(cur) {
                    Some(&b',') => cur += 1,
                    Some(&b']') => break Some(cur + 1),
                    _ => break None,
                }
            };
            v2.end();
            res
        }
        b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => {
            let end = parse_strict_json_primitive(out, i)?;
            if mask_all {
                for slot in &mut out[i..end] {
                    *slot = b'*';
                }
            }
            Some(end)
        }
        _ => None,
    }
}

fn parse_strict_json_primitive(bytes: &[u8], start: usize) -> Option<usize> {
    let end = match bytes.get(start)? {
        b't' => bytes[start..].starts_with(b"true").then_some(start + 4)?,
        b'f' => bytes[start..].starts_with(b"false").then_some(start + 5)?,
        b'n' => bytes[start..].starts_with(b"null").then_some(start + 4)?,
        b'-' | b'0'..=b'9' => {
            let mut p = start;
            if bytes[p] == b'-' {
                p += 1;
            }
            match bytes.get(p).copied()? {
                b'0' => p += 1,
                b'1'..=b'9' => {
                    p += 1;
                    while p < bytes.len() && bytes[p].is_ascii_digit() {
                        p += 1;
                    }
                }
                _ => return None,
            }
            if bytes.get(p) == Some(&b'.') {
                p += 1;
                if !bytes.get(p).is_some_and(u8::is_ascii_digit) {
                    return None;
                }
                while p < bytes.len() && bytes[p].is_ascii_digit() {
                    p += 1;
                }
            }
            if matches!(bytes.get(p), Some(b'e' | b'E')) {
                p += 1;
                if matches!(bytes.get(p), Some(b'+' | b'-')) {
                    p += 1;
                }
                if !bytes.get(p).is_some_and(u8::is_ascii_digit) {
                    return None;
                }
                while p < bytes.len() && bytes[p].is_ascii_digit() {
                    p += 1;
                }
            }
            p
        }
        _ => return None,
    };
    match bytes.get(end) {
        None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') => Some(end),
        Some(_) => None,
    }
}

/// Strict RFC 8259 §7 JSON string scanner (starting right after opening `"`).
fn find_json_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return std::str::from_utf8(&bytes[start..i]).ok().map(|_| i);
        }
        if b < 0x20 {
            return None;
        }
        if b == b'\\' {
            match *bytes.get(i + 1)? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 2,
                b'u' => {
                    let code = parse_u16_hex(bytes.get(i + 2..i + 6)?)?;
                    if (0xDC00..=0xDFFF).contains(&code) {
                        return None;
                    }
                    if (0xD800..=0xDBFF).contains(&code) {
                        if bytes.get(i + 6..i + 8) != Some(b"\\u") {
                            return None;
                        }
                        let low = parse_u16_hex(bytes.get(i + 8..i + 12)?)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return None;
                        }
                        i += 12;
                    } else {
                        i += 6;
                    }
                }
                _ => return None,
            }
            continue;
        }
        i += 1;
    }
    None
}
