//! The bounded salvage of a malformed XML body's tail into arguments.

use super::{
    ArgumentBudget, HashMapCollection, decode_name, find_subslice, is_blank,
    is_namespace_declaration, resolve_entity,
};

/// Add a salvaged XML entry if it fits within `budget`; returns `false` when
/// the budget is exhausted without aborting error reporting.
pub(super) fn salvage_add(
    collection: &mut HashMapCollection,
    budget: &mut ArgumentBudget,
    name: String,
    value: String,
) -> bool {
    if !budget.charge(name.len(), value.len()) {
        return false;
    }
    collection.add(name, value);
    true
}

/// Leniently expand predefined XML entities and valid numeric character
/// references in salvaged text/attribute values without ever expanding custom
/// DTD entities or failing on malformed references. Single-pass `O(N)`.
pub(super) fn normalize_xml_text_lenient(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    while pos < bytes.len() {
        let Some(rel) = wafi_common::find::byte(b'&', &bytes[pos..]) else {
            out.push_str(&text[pos..]);
            break;
        };
        out.push_str(&text[pos..pos + rel]);
        let amp = pos + rel;
        // Scan at most 32 bytes for `;` so bare `&` never rescans the tail.
        let search_end = (amp + 1 + 32).min(bytes.len());
        if let Some(semi_rel) = wafi_common::find::byte(b';', &bytes[amp + 1..search_end]) {
            let name = &text[amp + 1..amp + 1 + semi_rel];
            if let Some(resolved) = resolve_entity(name) {
                out.push_str(&resolved);
                pos = amp + 1 + semi_rel + 1;
                continue;
            }
        }
        out.push('&');
        pos = amp + 1;
    }
    out
}

/// Flush buffered text from any elements still open on the XML stack after a
/// mid-document syntax error or premature EOF.
#[allow(clippy::too_many_arguments)]
pub(super) fn flush_open_xml_elements(
    path: &mut Vec<String>,
    local_path: &mut Vec<String>,
    has_child: &mut Vec<bool>,
    text: &mut Vec<String>,
    into_xml: bool,
    into_args: bool,
    xml: &mut HashMapCollection,
    args_post: &mut HashMapCollection,
    xml_budget: &mut ArgumentBudget,
    args_budget: &mut ArgumentBudget,
    room: &mut usize,
) {
    while let Some(collected) = text.pop() {
        let trimmed = collected.trim();
        if into_xml && !trimmed.is_empty() && !path.is_empty() {
            let name = format!("xml.{}", path.join("."));
            let _ = salvage_add(xml, xml_budget, name, trimmed.to_string());
        }
        if into_args
            && (has_child.last() == Some(&false) || !is_blank(&collected))
            && *room > 0
            && !collected.is_empty()
        {
            let name = format!("xml.{}", local_path.join("."));
            if salvage_add(args_post, args_budget, name, collected) {
                *room -= 1;
            }
        }
        path.pop();
        local_path.pop();
        has_child.pop();
    }
}

/// Leniently extract attributes from a tag's raw attribute slice after a strict
/// attribute error (unquoted value, duplicate attribute, malformed entity, etc.),
/// skipping the first `skip_count` attributes already extracted by the strict
/// loop and skipping `xmlns` / `xmlns:*` declarations. Populates both `xml`
/// (when `into_xml`) and `args_post` (when `into_args`). Single-pass `O(N)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn salvage_xml_attributes(
    raw: &[u8],
    xml_prefix: &str,
    args_prefix: &str,
    skip_count: usize,
    into_xml: bool,
    into_args: bool,
    xml: &mut HashMapCollection,
    args_post: &mut HashMapCollection,
    xml_budget: &mut ArgumentBudget,
    args_budget: &mut ArgumentBudget,
    room: &mut usize,
) {
    let is_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0);
    let mut pos = 0;
    let mut seen = 0usize;
    while pos < raw.len() {
        while pos < raw.len() && is_ws(raw[pos]) {
            pos += 1;
        }
        if pos >= raw.len() {
            break;
        }
        let key_start = pos;
        while pos < raw.len() && !is_ws(raw[pos]) && !matches!(raw[pos], b'=' | b'/' | b'>') {
            pos += 1;
        }
        let key_bytes = &raw[key_start..pos];
        if key_bytes.is_empty() {
            pos += 1;
            continue;
        }
        while pos < raw.len() && is_ws(raw[pos]) {
            pos += 1;
        }
        if raw.get(pos) != Some(&b'=') {
            continue;
        }
        pos += 1;
        while pos < raw.len() && is_ws(raw[pos]) {
            pos += 1;
        }
        if pos >= raw.len() {
            break;
        }
        let val_bytes = if raw[pos] == b'"' || raw[pos] == b'\'' {
            let quote = raw[pos];
            pos += 1;
            let start = pos;
            match wafi_common::find::byte(quote, &raw[pos..]) {
                Some(len) => {
                    pos += len + 1;
                    &raw[start..start + len]
                }
                None => {
                    pos = raw.len();
                    &raw[start..]
                }
            }
        } else {
            let start = pos;
            while pos < raw.len() && !is_ws(raw[pos]) && raw[pos] != b'>' {
                pos += 1;
            }
            &raw[start..pos]
        };
        let key = decode_name(key_bytes);
        if seen < skip_count {
            seen += 1;
            continue;
        }
        seen += 1;
        if is_namespace_declaration(&key) {
            continue;
        }
        let raw_val = crate::bytes::text_cow(val_bytes);
        let mut value = normalize_xml_text_lenient(&raw_val);
        let mut kept_any = false;
        if into_xml {
            let name = format!("{xml_prefix}.@{key}");
            let v = if into_args {
                value.clone()
            } else {
                std::mem::take(&mut value)
            };
            if salvage_add(xml, xml_budget, name, v) {
                kept_any = true;
            }
        }
        if into_args && *room > 0 {
            let name = format!("{args_prefix}.@{key}");
            if salvage_add(args_post, args_budget, name, value) {
                *room -= 1;
                kept_any = true;
            }
        }
        if !kept_any {
            break;
        }
    }
}

/// True when `slice` begins with one of XML 1.0 §2.8's four DTD markup
/// declarations (`<!ELEMENT`, `<!ATTLIST`, `<!ENTITY`, `<!NOTATION`) followed
/// by ASCII whitespace.
pub(super) fn is_dtd_markup_decl(slice: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[b"<!ELEMENT", b"<!ATTLIST", b"<!ENTITY", b"<!NOTATION"];
    PREFIXES.iter().any(|p| {
        slice.len() > p.len()
            && slice[..p.len()].eq_ignore_ascii_case(p)
            && slice[p.len()].is_ascii_whitespace()
    })
}

/// Skip a valid W3C XML 1.0 §2.8 parameter entity reference (`%Name;`) at `i`.
fn skip_xml_pe_ref(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'%') {
        return None;
    }
    let mut j = i + 1;
    let &first = bytes.get(j)?;
    if !(first.is_ascii_alphabetic() || matches!(first, b'_' | b':') || first >= 0x80) {
        return None;
    }
    j += 1;
    while j < bytes.len()
        && (bytes[j].is_ascii_alphanumeric()
            || matches!(bytes[j], b'_' | b':' | b'-' | b'.')
            || bytes[j] >= 0x80)
    {
        j += 1;
    }
    (bytes.get(j) == Some(&b';')).then_some(j + 1)
}

/// Single-pass `O(N)` lenient XML tail scanner invoked only after
/// `crate::xml::Reader` stops on a mid-document syntax error. Extracts
/// remaining CDATA, element text (coalesced across comments and PIs), and tag
/// attributes within `xml_budget`, `args_budget`, and `room` without ever
/// expanding custom DTD entities.
#[allow(clippy::too_many_arguments)]
pub(super) fn salvage_xml_tail(
    tail: &[u8],
    mut in_prolog: bool,
    into_xml: bool,
    into_args: bool,
    xml: &mut HashMapCollection,
    args_post: &mut HashMapCollection,
    xml_budget: &mut ArgumentBudget,
    args_budget: &mut ArgumentBudget,
    room: &mut usize,
    doc_text: &mut String,
    doc_text_cap: usize,
    doc_text_multi: &mut bool,
    doc_text_truncated: &mut bool,
) {
    let mut pos = 0usize;
    let mut no_more_gt = false;
    let mut no_more_comment_end = false;
    let mut no_more_pi_gt = false;
    let mut cached_pi_gt: Option<usize> = None;
    let mut no_more_decl_gt = false;
    let mut doctype_scanned_up_to = 0usize;
    let pending_cap = tail.len().saturating_mul(3).max(65_536);
    let mut pending_text = String::new();
    let flush_pending = |pending_text: &mut String,
                         xml: &mut HashMapCollection,
                         args_post: &mut HashMapCollection,
                         xml_budget: &mut ArgumentBudget,
                         args_budget: &mut ArgumentBudget,
                         room: &mut usize,
                         doc_text: &mut String,
                         doc_text_multi: &mut bool,
                         doc_text_truncated: &mut bool| {
        if pending_text.is_empty() {
            return;
        }
        let val = std::mem::take(pending_text);
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return;
        }
        if into_xml {
            let _ = salvage_add(xml, xml_budget, "xml.#salvage".into(), trimmed.to_string());
            if !doc_text.is_empty() {
                *doc_text_multi = true;
            }
            let avail = doc_text_cap.saturating_sub(doc_text.len());
            if avail > 0 {
                if val.len() <= avail {
                    doc_text.push_str(&val);
                } else {
                    let mut end = avail;
                    while end > 0 && !val.is_char_boundary(end) {
                        end -= 1;
                    }
                    doc_text.push_str(&val[..end]);
                    *doc_text_truncated = true;
                }
            } else {
                *doc_text_truncated = true;
            }
        }
        if into_args && *room > 0 && salvage_add(args_post, args_budget, "xml.#salvage".into(), val)
        {
            *room -= 1;
        }
    };
    let append_pending = |pending_text: &mut String, chunk: &str| {
        let avail = pending_cap.saturating_sub(pending_text.len());
        if avail == 0 || chunk.is_empty() {
            return;
        }
        if chunk.len() <= avail {
            pending_text.push_str(chunk);
        } else {
            let mut end = avail;
            while end > 0 && !chunk.is_char_boundary(end) {
                end -= 1;
            }
            pending_text.push_str(&chunk[..end]);
        }
    };

    while pos < tail.len() {
        if tail[pos] == b'<' && !no_more_gt {
            if tail[pos..].starts_with(b"<![CDATA[") {
                pos += 9;
                let start = pos;
                let end = match find_subslice(&tail[pos..], b"]]>") {
                    Some(rel) => {
                        pos += rel + 3;
                        start + rel
                    }
                    None => {
                        pos = tail.len();
                        tail.len()
                    }
                };
                let val = crate::bytes::text(&tail[start..end]);
                append_pending(&mut pending_text, &val);
                continue;
            }
            if tail[pos..].starts_with(b"<!--") {
                pos += 4;
                // HTML5 abrupt-closing empty comments (`<!-->` and `<!--->`)
                // close immediately rather than swallowing up to a later `-->`.
                // Keep `pending_text` open across comments so comment-split
                // payloads (`a<!--c-->lert(1)`) reassemble into one value.
                if tail[pos..].starts_with(b">") {
                    pos += 1;
                } else if tail[pos..].starts_with(b"->") {
                    pos += 2;
                } else if !no_more_comment_end {
                    match find_subslice(&tail[pos..], b"-->") {
                        Some(rel) => pos += rel + 3,
                        None => no_more_comment_end = true,
                    }
                }
                continue;
            }
            if tail[pos..].starts_with(b"<?") {
                // Close valid XML PIs (`<?...?>`) at `?>`, close HTML5 bogus
                // comments (`<?x>`) at their first `>` so `<?x><q>...</q>?>`
                // cannot swallow `<q>`, and stop at `<` before a non-`?>` `>`
                // so unclosed `<?pi <q>...</q>` never skips `<q>`. Monotonic
                // `cached_pi_gt` keeps total scanning strictly O(N).
                pos += 2;
                if !no_more_pi_gt {
                    if cached_pi_gt.is_none_or(|g| g < pos) {
                        cached_pi_gt =
                            wafi_common::find::byte(b'>', &tail[pos..]).map(|rel| pos + rel);
                    }
                    match cached_pi_gt {
                        Some(gt) => {
                            if gt > pos && tail[gt - 1] == b'?' {
                                pos = gt + 1;
                            } else if let Some(rel) = wafi_common::find::byte(b'<', &tail[pos..gt])
                            {
                                pos += rel;
                            } else {
                                pos = gt + 1;
                            }
                        }
                        None => no_more_pi_gt = true,
                    }
                }
                continue;
            }
            if tail[pos..].starts_with(b"<!") {
                flush_pending(
                    &mut pending_text,
                    xml,
                    args_post,
                    xml_budget,
                    args_budget,
                    room,
                    doc_text,
                    doc_text_multi,
                    doc_text_truncated,
                );
                if no_more_decl_gt {
                    pos += 2;
                    continue;
                }
                let is_doctype = in_prolog
                    && pos >= doctype_scanned_up_to
                    && tail.len() >= pos + 9
                    && tail[pos..pos + 9].eq_ignore_ascii_case(b"<!DOCTYPE")
                    && tail
                        .get(pos + 9)
                        .is_none_or(|&b| b.is_ascii_whitespace() || b == b'[');
                if is_doctype {
                    let mut i = pos + 9;
                    let mut quote: Option<u8> = None;
                    let mut bracket_depth = 0usize;
                    let mut in_dtd_decl = false;
                    // W3C XML 1.0 §2.8 ExternalID quote budget at `bracket_depth == 0`:
                    // 0 = before ExternalID/intSubset, 1 = 1 quote left, 2 = 2 quotes left,
                    // 3 = done.
                    let mut ext_mode: u8 = 0;
                    let mut first_quoted_gt: Option<usize> = None;
                    let mut next_pos = None;
                    while i < tail.len() {
                        if bracket_depth > 0 {
                            if !in_dtd_decl && quote.is_none() {
                                if tail[i..].starts_with(b"<!--") {
                                    // Require the very first `>` after `<!--`
                                    // to be a real `-->` close; otherwise stop
                                    // at the first `<` before `gt` (preserving
                                    // opening tags like `<q a="...">`) or at
                                    // `gt + 1`.
                                    match wafi_common::find::byte(b'>', &tail[i + 4..]) {
                                        Some(rel) => {
                                            let gt = i + 4 + rel;
                                            if rel >= 2 && &tail[gt - 2..=gt] == b"-->" {
                                                i = gt + 1;
                                                continue;
                                            }
                                            next_pos = Some(
                                                wafi_common::find::byte(b'<', &tail[i + 4..gt])
                                                    .map_or(gt + 1, |lt| i + 4 + lt),
                                            );
                                            break;
                                        }
                                        None => {
                                            no_more_comment_end = true;
                                            break;
                                        }
                                    }
                                }
                                if tail[i..].starts_with(b"<?") {
                                    match wafi_common::find::byte(b'>', &tail[i + 2..]) {
                                        Some(rel) => {
                                            let gt = i + 2 + rel;
                                            if rel >= 1 && tail[gt - 1] == b'?' {
                                                i = gt + 1;
                                                continue;
                                            }
                                            next_pos = Some(
                                                wafi_common::find::byte(b'<', &tail[i + 2..gt])
                                                    .map_or(gt + 1, |lt| i + 2 + lt),
                                            );
                                            break;
                                        }
                                        None => {
                                            no_more_pi_gt = true;
                                            break;
                                        }
                                    }
                                }
                                if is_dtd_markup_decl(&tail[i..]) {
                                    in_dtd_decl = true;
                                    i += 2;
                                    continue;
                                }
                                // W3C XML 1.0 §2.8 `intSubset ::= (markupdecl | DeclSep)*`:
                                // only whitespace, `[`, `]`, `%PEReference;`,
                                // comments, PIs, and DTD markup declarations
                                // are valid here. Bare `>` resumes at `i + 1`;
                                // any other byte (`<`, `"`, `'`, or stray text
                                // such as `1 UNION SELECT ...`) bails at `i` so
                                // subsequent text/elements are salvaged.
                                match tail[i] {
                                    b' ' | b'\t' | b'\r' | b'\n' => {
                                        i += 1;
                                        continue;
                                    }
                                    b'[' => {
                                        bracket_depth += 1;
                                        i += 1;
                                        continue;
                                    }
                                    b']' => {
                                        bracket_depth -= 1;
                                        i += 1;
                                        continue;
                                    }
                                    b'%' => {
                                        if let Some(next) = skip_xml_pe_ref(tail, i) {
                                            i = next;
                                            continue;
                                        }
                                        next_pos = Some(i);
                                        break;
                                    }
                                    b'>' => {
                                        next_pos = Some(i + 1);
                                        break;
                                    }
                                    _ => {
                                        next_pos = Some(i);
                                        break;
                                    }
                                }
                            } else if in_dtd_decl {
                                if let Some(q) = quote {
                                    if tail[i] == b'>' && first_quoted_gt.is_none() {
                                        first_quoted_gt = Some(i);
                                    }
                                    if tail[i] == q {
                                        quote = None;
                                    }
                                    i += 1;
                                    continue;
                                }
                                if tail[i] == b'>' {
                                    in_dtd_decl = false;
                                    i += 1;
                                    continue;
                                }
                                if tail[i] == b'<' {
                                    // Unclosed DTD declaration ran into `<`:
                                    // rewind to the first quoted `>` if any
                                    // (`<!ENTITY a "unclosed >' OR "1"="1"<q>`),
                                    // otherwise stop at `<`.
                                    next_pos = Some(first_quoted_gt.map_or(i, |gt| gt + 1));
                                    break;
                                }
                                if tail[i] == b'"' || tail[i] == b'\'' {
                                    quote = Some(tail[i]);
                                }
                                i += 1;
                                continue;
                            }
                        }
                        let b = tail[i];
                        if bracket_depth == 0 && quote.is_none() {
                            if ext_mode == 0
                                && i > pos + 9
                                && tail[i - 1].is_ascii_whitespace()
                                && tail.get(i + 6).is_some_and(|c| c.is_ascii_whitespace())
                            {
                                if tail[i..].starts_with(b"SYSTEM") {
                                    ext_mode = 1;
                                    i += 6;
                                    continue;
                                }
                                if tail[i..].starts_with(b"PUBLIC") {
                                    ext_mode = 2;
                                    i += 6;
                                    continue;
                                }
                            }
                            if b == b'>' {
                                next_pos = Some(i + 1);
                                break;
                            }
                            if b == b'<' {
                                next_pos = Some(first_quoted_gt.map_or(i, |gt| gt + 1));
                                break;
                            }
                        }
                        if let Some(q) = quote {
                            if b == b'>' && first_quoted_gt.is_none() {
                                first_quoted_gt = Some(i);
                            }
                            if b == q {
                                quote = None;
                                ext_mode = if ext_mode == 2 { 1 } else { 3 };
                            }
                        } else if (b == b'"' || b == b'\'') && matches!(ext_mode, 1 | 2) {
                            quote = Some(b);
                        } else if b == b'[' {
                            ext_mode = 3;
                            bracket_depth += 1;
                        } else if b == b']' && bracket_depth > 0 {
                            bracket_depth -= 1;
                        }
                        i += 1;
                    }
                    doctype_scanned_up_to = doctype_scanned_up_to.max(i);
                    match next_pos {
                        Some(np) => {
                            // If a `>` appeared inside a quoted literal within
                            // the DOCTYPE (e.g. `<!ENTITY a "unclosed ><q>...</q>">`
                            // or `<!DOCTYPE r "><q>...</q><t>"</t>`), salvage
                            // the embedded range `[gt + 1..np]` with
                            // `in_prolog = false` (non-recursive, O(N)) before
                            // continuing at `np`.
                            if let Some(gt) = first_quoted_gt {
                                if gt + 1 < np {
                                    salvage_xml_tail(
                                        &tail[gt + 1..np],
                                        false,
                                        into_xml,
                                        into_args,
                                        xml,
                                        args_post,
                                        xml_budget,
                                        args_budget,
                                        room,
                                        doc_text,
                                        doc_text_cap,
                                        doc_text_multi,
                                        doc_text_truncated,
                                    );
                                }
                            }
                            pos = np;
                        }
                        None => {
                            if let Some(gt) = first_quoted_gt {
                                pos = gt + 1;
                            } else {
                                no_more_decl_gt = true;
                                pos += 2;
                            }
                        }
                    }
                } else {
                    // Non-DOCTYPE `<!...>` (malformed/bogus declaration):
                    // never track `[` or quotes (which HTML5/lenient parsers
                    // terminate at the first `>`), and stop at non-comment/PI
                    // `<` (such as `<tag>` or `<![CDATA[`) if unclosed so
                    // subsequent elements are never swallowed.
                    let mut i = pos + 2;
                    let mut next_pos = None;
                    while i < tail.len() {
                        if tail[i] == b'>' {
                            next_pos = Some(i + 1);
                            break;
                        }
                        if tail[i] == b'<'
                            && !tail[i..].starts_with(b"<!--")
                            && !tail[i..].starts_with(b"<?")
                        {
                            next_pos = Some(i);
                            break;
                        }
                        i += 1;
                    }
                    match next_pos {
                        Some(np) => pos = np,
                        None => {
                            no_more_decl_gt = true;
                            pos += 2;
                        }
                    }
                }
                continue;
            }
            // Start or end tag: locate closing `>` (single forward scan).
            // Only enter quote mode immediately after `=` (plus optional
            // whitespace) so bare quotes in attribute-name position (`<a '>`)
            // close at `>` per HTML5 §13.2.5.33 instead of swallowing markup.
            let mut i = pos + 1;
            let mut quote: Option<u8> = None;
            let mut expect_attr_val = false;
            let mut found = None;
            while i < tail.len() {
                let b = tail[i];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'>' {
                    found = Some(i);
                    break;
                } else if b == b'=' {
                    expect_attr_val = true;
                } else if expect_attr_val && (b == b'"' || b == b'\'') {
                    quote = Some(b);
                    expect_attr_val = false;
                } else if !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0) {
                    expect_attr_val = false;
                }
                i += 1;
            }
            let Some(gt) = found else {
                no_more_gt = true;
                continue;
            };
            let inside = &tail[pos + 1..gt];
            flush_pending(
                &mut pending_text,
                xml,
                args_post,
                xml_budget,
                args_budget,
                room,
                doc_text,
                doc_text_multi,
                doc_text_truncated,
            );
            pos = gt + 1;
            if !inside.starts_with(b"/") {
                in_prolog = false;
            }
            if (into_xml || into_args) && !inside.starts_with(b"/") {
                let trimmed = inside.strip_suffix(b"/").unwrap_or(inside);
                let name_end = trimmed
                    .iter()
                    .position(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0))
                    .unwrap_or(trimmed.len());
                if name_end > 0 && name_end < trimmed.len() {
                    let tag = decode_name(&trimmed[..name_end]);
                    let local_tag = tag.rsplit_once(':').map_or(tag.as_str(), |(_, l)| l);
                    let xml_prefix = format!("xml.{tag}");
                    let args_prefix = format!("xml.{local_tag}");
                    salvage_xml_attributes(
                        &trimmed[name_end..],
                        &xml_prefix,
                        &args_prefix,
                        0,
                        into_xml,
                        into_args,
                        xml,
                        args_post,
                        xml_budget,
                        args_budget,
                        room,
                    );
                }
            }
            continue;
        }
        // Plain text up to next `<` (or EOF when no more `>` exist).
        let start = pos;
        if no_more_gt {
            pos = tail.len();
        } else {
            pos += 1;
            match wafi_common::find::byte(b'<', &tail[pos..]) {
                Some(rel) => pos += rel,
                None => pos = tail.len(),
            }
        }
        let raw = crate::bytes::text_cow(&tail[start..pos]);
        let val = normalize_xml_text_lenient(&raw);
        append_pending(&mut pending_text, &val);
    }
    flush_pending(
        &mut pending_text,
        xml,
        args_post,
        xml_budget,
        args_budget,
        room,
        doc_text,
        doc_text_multi,
        doc_text_truncated,
    );
}
