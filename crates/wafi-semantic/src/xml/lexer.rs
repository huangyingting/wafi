//! Bounded XML 1.0 / DTD / Processing Instruction tokenizer.
//!
//! Properly skips `<!-- comments -->` and `<![CDATA[ ... ]]>`, parses DTD
//! `<!DOCTYPE ...>` and `<!ENTITY %? Name (SYSTEM|PUBLIC|Literal)>` grammar
//! slots (so words like `"system"` inside a quoted literal are never mistaken
//! for an external ID), and extracts XML start-tag namespaces and attributes.

use crate::profile::contains_ci;
use crate::profile::find_byte;
use std::ops::Range;

const MAX_TOKENS: usize = 512;
const MAX_ATTRS_PER_TAG: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExternalId<'a> {
    System(&'a [u8]),
    Public {
        pubid: &'a [u8],
        sysid: Option<&'a [u8]>,
    },
}

#[derive(Debug)]
pub(crate) enum XmlEvent<'a> {
    ProcessingInstruction {
        target: &'a [u8],
        attrs: Vec<(&'a [u8], &'a [u8])>,
        span: Range<usize>,
    },
    Doctype {
        external_id: Option<ExternalId<'a>>,
        has_subset: bool,
        span: Range<usize>,
    },
    EntityDecl {
        name: &'a [u8],
        external_id: Option<ExternalId<'a>>,
        value: Option<&'a [u8]>,
        span: Range<usize>,
    },
    StartTag {
        prefix: Option<&'a [u8]>,
        local_name: &'a [u8],
        attrs: Vec<(&'a [u8], &'a [u8])>,
        span: Range<usize>,
    },
}

#[derive(Debug)]
pub(crate) struct LexResult<'a> {
    pub events: Vec<XmlEvent<'a>>,
    pub over_budget: bool,
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':'
}

fn is_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
}

fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn read_name(s: &[u8], i: usize) -> Option<(&[u8], usize)> {
    if i >= s.len() || !is_name_start(s[i]) {
        return None;
    }
    let mut j = i + 1;
    while j < s.len() && is_name_char(s[j]) {
        j += 1;
    }
    Some((&s[i..j], j))
}

fn read_quoted(s: &[u8], i: usize) -> Option<(&[u8], usize)> {
    let q = *s.get(i)?;
    if q != b'"' && q != b'\'' {
        return None;
    }
    let start = i + 1;
    let mut j = start;
    while j < s.len() && s[j] != q {
        j += 1;
    }
    let end = j;
    if j < s.len() && s[j] == q {
        j += 1;
    }
    Some((&s[start..end], j))
}

/// Parse `(SYSTEM Literal | PUBLIC Literal Literal?)` in DTD grammar position.
fn parse_external_id(s: &[u8], i: usize) -> Option<(ExternalId<'_>, usize)> {
    let i = skip_ws(s, i);
    let (kw, after_kw) = read_name(s, i)?;
    if kw.eq_ignore_ascii_case(b"SYSTEM") {
        let j = skip_ws(s, after_kw);
        let (uri, end) = read_quoted(s, j).unwrap_or((&b""[..], j));
        return Some((ExternalId::System(uri), end));
    }
    if kw.eq_ignore_ascii_case(b"PUBLIC") {
        let j = skip_ws(s, after_kw);
        let (pubid, after_pub) = read_quoted(s, j).unwrap_or((&b""[..], j));
        let k = skip_ws(s, after_pub);
        let (sysid, end) = match read_quoted(s, k) {
            Some((u, e)) => (Some(u), e),
            None => (None, after_pub),
        };
        return Some((ExternalId::Public { pubid, sysid }, end));
    }
    None
}

/// Parse XML attributes or PI pseudo-attributes (`name="val"` / `name='val'` / unquoted).
fn parse_attrs(s: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut attrs = Vec::new();
    let mut i = 0usize;
    while i < s.len() && attrs.len() < MAX_ATTRS_PER_TAG {
        i = skip_ws(s, i);
        if i >= s.len() || matches!(s[i], b'/' | b'>' | b'?') {
            break;
        }
        let Some((name, after_name)) = read_name(s, i) else {
            i += 1;
            continue;
        };
        let j = skip_ws(s, after_name);
        if j < s.len() && s[j] == b'=' {
            let k = skip_ws(s, j + 1);
            if let Some((val, end)) = read_quoted(s, k) {
                attrs.push((name, val));
                i = end;
            } else {
                let vstart = k;
                let mut vend = k;
                while vend < s.len()
                    && !s[vend].is_ascii_whitespace()
                    && !matches!(s[vend], b'>' | b'/' | b'?')
                {
                    vend += 1;
                }
                attrs.push((name, &s[vstart..vend]));
                i = vend;
            }
        } else {
            i = j;
        }
    }
    attrs
}

/// Find the closing `>` of a declaration respecting quotes and `[...]`.
fn find_decl_end(s: &[u8], start: usize) -> usize {
    let mut i = start;
    let mut in_quote: Option<u8> = None;
    let mut bracket_depth = 0usize;
    while i < s.len() {
        let b = s[i];
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'>' if bracket_depth == 0 => return i + 1,
                _ => {}
            }
        }
        i += 1;
    }
    s.len()
}

/// Find the closing `>` of a start tag respecting quotes.
fn find_tag_end(s: &[u8], start: usize) -> usize {
    let mut i = start;
    let mut in_quote: Option<u8> = None;
    while i < s.len() {
        let b = s[i];
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'>' => return i + 1,
                _ => {}
            }
        }
        i += 1;
    }
    s.len()
}

/// Tokenize XML / DTD / Processing Instructions in linear time.
pub(crate) fn lex(input: &[u8]) -> LexResult<'_> {
    let mut events = Vec::new();
    let mut over_budget = false;
    let mut i = 0usize;
    // Monotonic forward cursors so repeated unclosed `<![CDATA[` or `<?`
    // openers never rescan the tail quadratically.
    let mut next_cdata_end: Option<usize> = None;
    let mut next_cdata_dtd: Option<usize> = None;
    let mut next_pi_close: Option<usize> = None;

    while i < input.len() {
        let Some(k) = find_byte(&input[i..], b'<') else {
            break;
        };
        i += k;
        if events.len() >= MAX_TOKENS {
            over_budget = true;
            break;
        }

        // Skip `<!-- ... -->` XML comments.
        if input[i..].starts_with(b"<!--") {
            i = input[i + 4..]
                .windows(3)
                .position(|w| w == b"-->")
                .map(|r| i + 4 + r + 3)
                .unwrap_or(input.len());
            continue;
        }

        // `<![CDATA[ ... ]]>`: skip ordinary CDATA, but descend into inner DTD
        // declarations if an attacker smuggled `<!DOCTYPE`/`<!ENTITY` inside CDATA (SOAP XXE).
        if input[i..].len() >= 9 && input[i..i + 9].eq_ignore_ascii_case(b"<![cdata[") {
            let body_start = i + 9;
            let cdata_end = match next_cdata_end {
                Some(pos) if pos >= body_start => pos,
                _ => {
                    let pos = input[body_start..]
                        .windows(3)
                        .position(|w| w == b"]]>")
                        .map(|r| body_start + r)
                        .unwrap_or(input.len());
                    next_cdata_end = Some(pos);
                    pos
                }
            };
            let dtd_pos = match next_cdata_dtd {
                Some(pos) if pos >= body_start => pos,
                _ => {
                    let pos = input[body_start..cdata_end]
                        .windows(8)
                        .position(|w| {
                            w.eq_ignore_ascii_case(b"<!entity")
                                || w.eq_ignore_ascii_case(b"<!doctyp")
                        })
                        .map(|r| body_start + r)
                        .unwrap_or(cdata_end);
                    next_cdata_dtd = Some(pos);
                    pos
                }
            };
            if dtd_pos < cdata_end {
                i = body_start;
            } else {
                i = (cdata_end + 3).min(input.len());
            }
            continue;
        }

        // Processing instruction `<?target ... ?>`.
        if input[i..].starts_with(b"<?") {
            let body_start = i + 2;
            let pi_close = match next_pi_close {
                Some(pos) if pos >= body_start => pos,
                _ => {
                    let pos = input[body_start..]
                        .windows(2)
                        .position(|w| w == b"?>")
                        .map(|r| body_start + r)
                        .unwrap_or(input.len());
                    next_pi_close = Some(pos);
                    pos
                }
            };
            let end = if pi_close < input.len() {
                pi_close + 2
            } else {
                find_tag_end(input, body_start)
            };
            let inner_end = if pi_close < input.len() {
                pi_close
            } else {
                end.min(input.len())
            };
            if let Some((target, after_target)) = read_name(input, body_start) {
                let attrs = parse_attrs(&input[after_target..inner_end]);
                events.push(XmlEvent::ProcessingInstruction {
                    target,
                    attrs,
                    span: i..end,
                });
            }
            i = end;
            continue;
        }

        // DTD declarations `<!ENTITY ...>` and `<!DOCTYPE ...>`.
        if input[i..].starts_with(b"<!") {
            if let Some((decl_kw, after_kw)) = read_name(input, i + 2) {
                if decl_kw.eq_ignore_ascii_case(b"ENTITY") {
                    let end = find_decl_end(input, after_kw);
                    let mut p = skip_ws(input, after_kw);
                    if p < end && input[p] == b'%' {
                        p = skip_ws(input, p + 1);
                    }
                    if let Some((name, after_name)) = read_name(input, p) {
                        let q = skip_ws(input, after_name);
                        let (external_id, value) =
                            if let Some((ext, _)) = parse_external_id(input, q) {
                                (Some(ext), None)
                            } else if let Some((val, _)) = read_quoted(input, q) {
                                (None, Some(val))
                            } else {
                                (None, None)
                            };
                        events.push(XmlEvent::EntityDecl {
                            name,
                            external_id,
                            value,
                            span: i..end,
                        });
                    }
                    i = end;
                    continue;
                }

                if decl_kw.eq_ignore_ascii_case(b"DOCTYPE") {
                    // Parse `<!DOCTYPE Name ExternalID? [?` while descending into `[ ... ]`!
                    let mut p = skip_ws(input, after_kw);
                    if let Some((_, after_root)) = read_name(input, p) {
                        p = skip_ws(input, after_root);
                    }
                    let (external_id, after_ext) = match parse_external_id(input, p) {
                        Some((ext, e)) => (Some(ext), e),
                        None => (None, p),
                    };
                    // Advance to `[` or `>` respecting quotes so we can descend into internal subset.
                    let mut scan = after_ext;
                    let mut in_q: Option<u8> = None;
                    while scan < input.len() {
                        let b = input[scan];
                        if let Some(q) = in_q {
                            if b == q {
                                in_q = None;
                            }
                        } else if b == b'"' || b == b'\'' {
                            in_q = Some(b);
                        } else if b == b'[' || b == b'>' {
                            break;
                        }
                        scan += 1;
                    }
                    // Require `[` to actually introduce a DTD internal subset (`<!` or `%` before `]>`),
                    // preventing truncated JSON strings like `"<!DOCTYPE html","..."` from mistaking a JSON `[` for DTD!
                    let has_subset = if scan < input.len() && input[scan] == b'[' {
                        let tail = &input[scan + 1..(scan + 1 + 256).min(input.len())];
                        tail.windows(2).any(|w| w == b"<!") || tail.contains(&b'%')
                    } else {
                        false
                    };
                    events.push(XmlEvent::Doctype {
                        external_id,
                        has_subset,
                        span: i..scan.min(input.len()),
                    });
                    i = if scan < input.len() {
                        scan + 1
                    } else {
                        input.len()
                    };
                    continue;
                }
            }
            // Other DTD declaration: skip it, its quoted parts too. Anything
            // else after `<!` declares nothing, so quotes there hide nothing.
            let declaration = read_name(input, i + 2).is_some_and(|(keyword, _)| {
                [&b"ELEMENT"[..], b"ATTLIST", b"NOTATION"]
                    .iter()
                    .any(|d| keyword.eq_ignore_ascii_case(d))
            });
            i = if declaration {
                find_decl_end(input, i + 2)
            } else {
                i + 2
            };
            continue;
        }

        // End tag `</...>`: skip cleanly.
        if input[i..].starts_with(b"</") {
            i = find_tag_end(input, i + 2);
            continue;
        }

        // Start tag `<prefix:local attr="val" ...>` — only record XML-relevant tags
        // (namespaced tags, `xmlns` declarations, or `include`/`stylesheet`/`transform`)
        // so large ordinary HTML/telemetry payloads never exhaust the DTD event budget.
        if let Some((full_name, after_name)) = read_name(input, i + 1) {
            let end = find_tag_end(input, after_name);
            let inner_end = if end > after_name && input[end - 1] == b'>' {
                let mut e = end - 1;
                if e > after_name && input[e - 1] == b'/' {
                    e -= 1;
                }
                e
            } else {
                end
            };
            let (prefix, local_name) = match full_name.iter().position(|&b| b == b':') {
                Some(colon) => (Some(&full_name[..colon]), &full_name[colon + 1..]),
                None => (None, full_name),
            };
            let attr_slice = &input[after_name..inner_end];
            let relevant = prefix.is_some()
                || local_name.eq_ignore_ascii_case(b"include")
                || local_name.eq_ignore_ascii_case(b"stylesheet")
                || local_name.eq_ignore_ascii_case(b"transform")
                || contains_ci(attr_slice, b"xmlns");
            if relevant {
                let attrs = parse_attrs(attr_slice);
                events.push(XmlEvent::StartTag {
                    prefix,
                    local_name,
                    attrs,
                    span: i..end,
                });
            }
            i = end;
            continue;
        }

        i += 1;
    }

    LexResult {
        events,
        over_budget,
    }
}
