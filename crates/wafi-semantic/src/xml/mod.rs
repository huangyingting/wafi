//! XML / XXE / XInclude / XSLT semantic analyser built on a bounded XML 1.0 / DTD
//! tokenizer (`lexer.rs`) and an entity-expansion amplification dependency graph.
//!
//! Detects:
//! - External entities (`<!ENTITY %? name SYSTEM|PUBLIC "...">`)
//! - External DTDs (`<!DOCTYPE root SYSTEM|PUBLIC "...">`, excluding benign W3C HTML/XHTML DTDs)
//! - Entity-expansion bombs (Billion Laughs / quadratic blowup) via transitive
//!   entity-reference graph amplification analysis
//! - XInclude (`xi:include` or any prefix bound to `http://www.w3.org/2001/XInclude`)
//! - XSLT injection (`<?xml-stylesheet href="http://..."?>`, `<xsl:stylesheet>` / `<xsl:transform>`
//!   with `document()`, extension functions, or external `include`/`import`)
//! - UTF-7 XML smuggling (`<?xml ... encoding="UTF-7"?>`) and remote `<?import implementation="..."?>`

mod lexer;

use std::collections::HashMap;

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};
use lexer::{ExternalId, XmlEvent};

const MAX_SCAN_BYTES: usize = 256 * 1024;
const MAX_ENTITY_NODES: usize = 64;

/// Fast prefilter: XML XXE/XInclude/XSLT requires `<` plus `!`, `:`, or `?`;
/// XPath injection requires XPath structural punctuation (`//`, `::`, `[...]`, `|`, `(`).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 8 {
        return false;
    }
    if profile.len >= 10
        && profile.has(ByteClass::Lt)
        && profile
            .has_any(ByteClass::Bang as u32 | ByteClass::Colon as u32 | ByteClass::OpPunct as u32)
    {
        return true;
    }
    // XPath injection fast gate: must have XPath axis/path/predicate syntax.
    ((profile.has(ByteClass::Slash)
        || profile.has(ByteClass::Colon)
        || profile.has(ByteClass::Bracket))
        && (profile.has(ByteClass::Pipe)
            || profile.has(ByteClass::Paren)
            || (profile.has_quote() && profile.has(ByteClass::Bracket))))
        || (profile.has(ByteClass::Colon)
            && profile.has(ByteClass::OpPunct)
            && profile.has(ByteClass::Slash))
}

pub struct XmlAnalyser;

impl Analyser for XmlAnalyser {
    fn language(&self) -> Language {
        Language::Xml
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
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn has_external_uri_scheme(val: &[u8]) -> bool {
    let v = val.trim_ascii_start();
    const SCHEMES: &[&[u8]] = &[
        b"http://",
        b"https://",
        b"file:",
        b"ftp://",
        b"php://",
        b"expect://",
        b"gopher://",
        b"jar://",
        b"netdoc:",
        b"data:",
    ];
    SCHEMES
        .iter()
        .any(|s| v.len() >= s.len() && v[..s.len()].eq_ignore_ascii_case(s))
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Extract general (`&name;`) and parameter (`%name;`) entity references inside an
/// internal entity literal value (ignoring built-in XML entities `&lt;`, `&gt;`,
/// `&amp;`, `&quot;`, `&apos;`, and numeric char refs `&#...;`).
fn extract_entity_refs(val: &[u8]) -> Vec<Vec<u8>> {
    let mut refs = Vec::new();
    let mut i = 0usize;
    while i < val.len() {
        if val[i] == b'&' || val[i] == b'%' {
            let start = i + 1;
            if start < val.len() && (val[start].is_ascii_alphabetic() || val[start] == b'_') {
                let mut j = start + 1;
                while j < val.len()
                    && (val[j].is_ascii_alphanumeric() || matches!(val[j], b'_' | b'-' | b'.'))
                {
                    j += 1;
                }
                if j < val.len() && val[j] == b';' {
                    let name = &val[start..j];
                    let is_builtin = name.eq_ignore_ascii_case(b"lt")
                        || name.eq_ignore_ascii_case(b"gt")
                        || name.eq_ignore_ascii_case(b"amp")
                        || name.eq_ignore_ascii_case(b"quot")
                        || name.eq_ignore_ascii_case(b"apos");
                    if !is_builtin {
                        refs.push(name.to_ascii_lowercase());
                    }
                    i = j + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    refs
}

/// Compute entity expansion amplification across the declared internal entity graph.
/// Returns `true` if the graph exhibits cyclic, exponential (Billion Laughs), or
/// high-fanout nested entity expansion.
fn is_entity_expansion_bomb(entities: &HashMap<Vec<u8>, Vec<Vec<u8>>>) -> bool {
    if entities.len() < 2 {
        return false;
    }
    let total_refs: usize = entities.values().map(Vec::len).sum();
    if total_refs == 0 {
        return false;
    }

    // Iterative bounded expansion score (no recursion, strictly linear in nodes * edges).
    // Each entity starts at weight 1; for up to 16 relaxation passes, weight[u] = sum(weight[v])
    // for all referenced entities v (defaulting to 1 for undeclared/leaf refs).
    let mut weight: HashMap<&[u8], usize> = entities.keys().map(|k| (k.as_slice(), 1)).collect();
    let mut max_chain_depth = 0usize;

    for pass in 0..16 {
        let mut changed = false;
        let mut next = weight.clone();
        for (name, refs) in entities {
            if refs.is_empty() {
                continue;
            }
            let mut sum = 0usize;
            for r in refs {
                let w = weight.get(r.as_slice()).copied().unwrap_or(1);
                sum = sum.saturating_add(w).min(100_000);
            }
            if sum > *next.get(name.as_slice()).unwrap_or(&1) {
                next.insert(name.as_slice(), sum);
                changed = true;
                max_chain_depth = max_chain_depth.max(pass + 1);
            }
            if sum >= 32 {
                return true;
            }
        }
        weight = next;
        if !changed {
            break;
        }
    }

    // Cycle detected (still changing at pass 16) or classic 2+ entity chain with >= 4 refs.
    max_chain_depth >= 16 || (entities.len() >= 2 && total_refs >= 4)
}

/// Normalize UTF-16LE / UTF-16BE (with or without BOM) ASCII XML streams into
/// plain UTF-8/ASCII bytes so XXE/DTD smuggling via UTF-16 cannot evade the lexer.
fn normalize_utf16_xml(slice: &[u8]) -> Option<Vec<u8>> {
    if slice.len() < 16 {
        return None;
    }
    let (body, is_be) = if slice.starts_with(&[0xFF, 0xFE]) {
        (&slice[2..], false)
    } else if slice.starts_with(&[0xFE, 0xFF]) {
        (&slice[2..], true)
    } else {
        // Heuristic without BOM: look for NUL-interleaved `<` (`\x00<` or `<\x00`) in first 64 bytes.
        let head = &slice[..slice.len().min(64)];
        if head.windows(2).any(|w| w == b"\x00<") {
            (slice, true)
        } else if head.windows(2).any(|w| w == b"<\x00") {
            (slice, false)
        } else {
            return None;
        }
    };
    if body.len() < 12 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() / 2);
    let mut i = 0;
    let mut nul_pairs = 0usize;
    let mut total_pairs = 0usize;
    while i + 1 < body.len() {
        let (hi, lo) = if is_be {
            (body[i], body[i + 1])
        } else {
            (body[i + 1], body[i])
        };
        total_pairs += 1;
        if hi == 0 && lo < 0x80 {
            nul_pairs += 1;
            out.push(lo);
        } else if hi < 0x80 && lo < 0x80 && hi != 0 && lo != 0 {
            // Not UTF-16; abort if too few NUL pairs.
            out.push(body[i]);
            out.push(body[i + 1]);
        }
        i += 2;
    }
    if total_pairs >= 6 && nul_pairs * 2 >= total_pairs && out.contains(&b'<') {
        Some(out)
    } else {
        None
    }
}

/// Bounded check for dense encrypted bot-telemetry noise (e.g. Akamai `sensor_data`).
fn has_dense_telemetry_noise(slice: &[u8]) -> bool {
    if slice.len() < 48 {
        return false;
    }
    let sample = &slice[..slice.len().min(1024)];
    let mut mask = 0u32;
    let mut spaces = 0usize;
    let mut syms = 0usize;
    for &b in sample {
        if b == b' ' {
            spaces += 1;
            continue;
        }
        if !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'-' | b'.' | b'/') {
            syms += 1;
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
            b'\\' => 13,
            b'"' => 14,
            b'\'' => 15,
            b'`' => 16,
            b'$' => 17,
            b'<' => 18,
            b'>' => 19,
            _ => continue,
        };
        mask |= 1u32 << bit;
    }
    mask.count_ones() >= 9 && syms * 100 >= sample.len() * 16 && spaces * 6 <= sample.len()
}

/// Detect structural XPath 1.0/2.0 injection payloads (predicate breakout, union `| //`,
/// axis traversal `ancestor::`/`descendant::`, and boolean/blind XPath extraction functions).
fn detect_xpath_injection(slice: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if slice.len() > 2048 || has_dense_telemetry_noise(slice) {
        return None;
    }
    const XPATH_AXES: &[&[u8]] = &[
        b"ancestor::",
        b"ancestor-or-self::",
        b"descendant::",
        b"descendant-or-self::",
        b"following::",
        b"following-sibling::",
        b"preceding::",
        b"preceding-sibling::",
        b"parent::",
        b"child::",
        b"attribute::",
    ];
    // Helper: check if `//` at `idx` starts an XPath descendant path (`//*` or `//node`),
    // excluding URL schemes (`://`), protocol-relative hosts (`//cdn.example.com`), and JS comments (`// `).
    let is_xpath_descendant_at = |idx: usize| -> bool {
        if idx + 2 >= slice.len() || slice[idx] != b'/' || slice[idx + 1] != b'/' {
            return false;
        }
        if idx > 0 && slice[idx - 1] == b':' {
            return false;
        }
        let first = slice[idx + 2];
        if first == b'*' {
            return true;
        }
        if !first.is_ascii_alphabetic() {
            return false;
        }
        // Scan identifier; if followed by `.` + alpha (e.g. `//www.example.com`), it's a host.
        let mut j = idx + 3;
        while j < slice.len()
            && (slice[j].is_ascii_alphanumeric() || matches!(slice[j], b'_' | b'-'))
        {
            j += 1;
        }
        if j + 1 < slice.len() && slice[j] == b'.' && slice[j + 1].is_ascii_alphabetic() {
            return false;
        }
        true
    };

    // 1. Explicit XPath axes (`ancestor::*`, `descendant::user`, `child::node()`).
    if profile.has(ByteClass::Colon) && slice.windows(2).any(|w| w == b"::") {
        for axis in XPATH_AXES {
            if let Some(pos) = slice
                .windows(axis.len())
                .position(|w| w.eq_ignore_ascii_case(axis))
            {
                let after = slice.get(pos + axis.len()).copied();
                if after.is_some_and(|b| b == b'*' || b.is_ascii_alphabetic()) {
                    // Reject URLs/C++ scope resolution by requiring XPath context:
                    // quote breakout, predicate `]`/`[`, slash `/`, pipe `|`, or `node()`/`*`.
                    if profile.has_quote()
                        || profile.has(ByteClass::Bracket)
                        || profile.has(ByteClass::Slash)
                        || profile.has(ByteClass::Pipe)
                        || after == Some(b'*')
                    {
                        return Some(Finding {
                            tier: Tier::High,
                            construct: "xml.xpath_injection",
                            context: "xpath",
                            span: pos..(pos + axis.len() + 1).min(slice.len()),
                        });
                    }
                }
            }
        }
    }

    // 2. XPath union with root/descendant path (`'] | //user/* | '`, `1] | //password | //a[1`).
    // Exclude URLs (`http://`, `//cdn.example.com`).
    if profile.has(ByteClass::Pipe) && profile.has(ByteClass::Slash) {
        for i in 0..slice.len().saturating_sub(2) {
            if slice[i] == b'|' {
                let mut j = i + 1;
                while j < slice.len() && slice[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + 1 < slice.len() && slice[j] == b'/' {
                    let is_xpath_path = is_xpath_descendant_at(j) || slice[j + 1] == b'*';
                    if is_xpath_path {
                        return Some(Finding {
                            tier: Tier::High,
                            construct: "xml.xpath_injection",
                            context: "xpath",
                            span: i..(j + 2).min(slice.len()),
                        });
                    }
                }
            }
        }
    }

    // 3. XPath function calls combined with XPath path (`//...`, `/*`, `node()`,
    //    or quote/predicate breakout `'] and string-length(...)`).
    // Single-pass scan anchored on `(` instead of 15 separate full-slice searches.
    if profile.has(ByteClass::Paren) {
        let mut distinctive_hits = 0usize;
        let mut generic_hits = 0usize;
        let mut first_pos = 0usize;
        for (p, &b) in slice.iter().enumerate() {
            if b != b'(' || p < 4 {
                continue;
            }
            let mut s = p;
            while s > 0 && p - s < 16 {
                let c = slice[s - 1];
                if c.is_ascii_lowercase() || c == b'-' {
                    s -= 1;
                } else {
                    break;
                }
            }
            if s == p {
                continue;
            }
            if s > 0
                && (slice[s - 1].is_ascii_alphanumeric()
                    || slice[s - 1] == b'_'
                    || slice[s - 1] == b'.')
            {
                continue;
            }
            let ident = &slice[s..p];
            let next_close = slice.get(p + 1) == Some(&b')');
            let is_distinctive = matches!(
                ident,
                b"string-length"
                    | b"normalize-space"
                    | b"local-name"
                    | b"namespace-uri"
                    | b"starts-with"
            ) || (next_close
                && matches!(ident, b"position" | b"last" | b"node" | b"text"));
            let is_generic = !is_distinctive
                && (matches!(ident, b"substring" | b"count" | b"contains" | b"name")
                    || (next_close && matches!(ident, b"true" | b"false")));
            if is_distinctive || is_generic {
                if distinctive_hits == 0 && generic_hits == 0 {
                    first_pos = s;
                }
                if is_distinctive {
                    distinctive_hits += 1;
                } else {
                    generic_hits += 1;
                }
            }
        }
        let func_hits = distinctive_hits + generic_hits;
        if func_hits > 0 {
            let has_xpath_descendant =
                (0..slice.len().saturating_sub(2)).any(&is_xpath_descendant_at);
            let has_xpath_wildcard =
                slice.windows(2).any(|w| w == b"/*") && !slice.windows(2).any(|w| w == b"*/");
            // Only bracket predicate breakouts (`']` / `"]`), NOT `')` which closes normal calls.
            let has_pred_breakout = slice.windows(2).any(|w| w == b"']" || w == b"\"]");
            let has_xpath_bool_tautology = (contains_ci(slice, b"or true()")
                || contains_ci(slice, b"or count(")
                || contains_ci(slice, b"and count(")
                || contains_ci(slice, b"and string-length(")
                || contains_ci(slice, b"and substring(")
                || contains_ci(slice, b"and starts-with(")
                || contains_ci(slice, b"and contains(")
                || contains_ci(slice, b"and local-name("))
                && (profile.has_quote() || profile.has(ByteClass::Bracket));

            if has_xpath_descendant
                || has_xpath_wildcard
                || has_xpath_bool_tautology
                || (has_pred_breakout && func_hits >= 1)
                || (distinctive_hits >= 1
                    && func_hits >= 2
                    && (profile.has_quote() || profile.has(ByteClass::Bracket)))
            {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "xml.xpath_injection",
                    context: "xpath",
                    span: first_pos..slice.len(),
                });
            }
        }
    }

    // 4. Predicate quote-breakout into XPath path (`']//*`, `']/*`).
    // Do not match bare `"][` or `'][`, which occur routinely in CSS attribute selectors
    // (`div[class="a"][id="b"]`) and JS nested bracket indexing (`obj["a"]["b"]`).
    if profile.has_quote() && profile.has(ByteClass::Bracket) && profile.has(ByteClass::Slash) {
        for &pat in &[b"']//" as &[u8], b"\"]//", b"']/*", b"\"]/*"] {
            if let Some(pos) = slice.windows(pat.len()).position(|w| w == pat) {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "xml.xpath_injection",
                    context: "xpath",
                    span: pos..(pos + pat.len()),
                });
            }
        }
    }

    None
}

/// Detect XXE, external DTD, XInclude, XSLT injection, entity-expansion bombs, or XPath injection in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if !maybe_matches(profile) {
        return None;
    }
    let raw_slice = &input[..input.len().min(MAX_SCAN_BYTES)];
    let utf16_owned;
    let slice: &[u8] = if profile.has(ByteClass::Nul)
        && let Some(decoded) = normalize_utf16_xml(raw_slice)
    {
        utf16_owned = decoded;
        &utf16_owned
    } else {
        raw_slice
    };

    let mut best: Option<Finding> = None;

    if !profile.has(ByteClass::Lt) {
        return detect_xpath_injection(slice, profile);
    }

    let lexed = lexer::lex(slice);
    if lexed.over_budget {
        update_best(
            &mut best,
            Finding {
                tier: Tier::Medium,
                construct: "xml.over_budget",
                context: "xml",
                span: 0..slice.len(),
            },
        );
    }

    let mut entities: HashMap<Vec<u8>, Vec<Vec<u8>>> = HashMap::new();
    let mut saw_doctype_subset = false;
    let mut xinclude_prefixes: Vec<Vec<u8>> = vec![b"xi".to_vec()];
    let mut xslt_prefixes: Vec<Vec<u8>> = vec![b"xsl".to_vec()];
    let mut default_ns_xinclude = false;
    let mut default_ns_xslt = false;
    let mut in_xslt_root = false;

    for ev in &lexed.events {
        match ev {
            XmlEvent::ProcessingInstruction {
                target,
                attrs,
                span,
            } => {
                if target.eq_ignore_ascii_case(b"xml-stylesheet") {
                    if let Some((_, href)) =
                        attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(b"href"))
                        && has_external_uri_scheme(href)
                    {
                        update_best(
                            &mut best,
                            Finding {
                                tier: Tier::High,
                                construct: "xml.xslt_stylesheet",
                                context: "pi",
                                span: span.clone(),
                            },
                        );
                    }
                } else if target.eq_ignore_ascii_case(b"xml") {
                    if let Some((_, enc)) = attrs
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(b"encoding"))
                        && enc.trim_ascii().eq_ignore_ascii_case(b"utf-7")
                    {
                        update_best(
                            &mut best,
                            Finding {
                                tier: Tier::High,
                                construct: "xml.utf7_encoding",
                                context: "pi",
                                span: span.clone(),
                            },
                        );
                    }
                } else if target.eq_ignore_ascii_case(b"import")
                    && let Some((_, imp)) = attrs
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(b"implementation"))
                    && has_external_uri_scheme(imp)
                {
                    update_best(
                        &mut best,
                        Finding {
                            tier: Tier::High,
                            construct: "xml.remote_import",
                            context: "pi",
                            span: span.clone(),
                        },
                    );
                }
            }
            XmlEvent::EntityDecl {
                name,
                external_id,
                value,
                span,
            } => {
                if external_id.is_some() {
                    update_best(
                        &mut best,
                        Finding {
                            tier: Tier::High,
                            construct: "xml.xxe_external_entity",
                            context: "entity",
                            span: span.clone(),
                        },
                    );
                } else if let Some(val) = value
                    && entities.len() < MAX_ENTITY_NODES
                {
                    entities.insert(name.to_ascii_lowercase(), extract_entity_refs(val));
                }
            }
            XmlEvent::Doctype {
                external_id,
                has_subset,
                span,
            } => {
                if *has_subset {
                    saw_doctype_subset = true;
                }
                if let Some(ext) = external_id {
                    match ext {
                        ExternalId::System(_) => {
                            update_best(
                                &mut best,
                                Finding {
                                    tier: Tier::High,
                                    construct: "xml.xxe_external_dtd",
                                    context: "doctype",
                                    span: span.clone(),
                                },
                            );
                        }
                        ExternalId::Public { pubid, sysid } => {
                            let is_w3c_html = contains_ci(pubid, b"-//w3c//dtd html")
                                || contains_ci(pubid, b"-//w3c//dtd xhtml");
                            let has_ext = sysid.is_some_and(has_external_uri_scheme);
                            if !is_w3c_html && has_ext {
                                update_best(
                                    &mut best,
                                    Finding {
                                        tier: Tier::High,
                                        construct: "xml.xxe_external_dtd",
                                        context: "doctype",
                                        span: span.clone(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
            XmlEvent::StartTag {
                prefix,
                local_name,
                attrs,
                span,
            } => {
                // Record XML namespace bindings declared on this element.
                for (k, v) in attrs {
                    if k.eq_ignore_ascii_case(b"xmlns") {
                        if contains_ci(v, b"2001/xinclude") {
                            default_ns_xinclude = true;
                        } else if contains_ci(v, b"1999/xsl/transform") {
                            default_ns_xslt = true;
                        }
                    } else if k.len() > 6 && k[..6].eq_ignore_ascii_case(b"xmlns:") {
                        let pfx = k[6..].to_ascii_lowercase();
                        if contains_ci(v, b"2001/xinclude") {
                            if xinclude_prefixes.len() < 8 && !xinclude_prefixes.contains(&pfx) {
                                xinclude_prefixes.push(pfx);
                            }
                        } else if contains_ci(v, b"1999/xsl/transform")
                            && xslt_prefixes.len() < 8
                            && !xslt_prefixes.contains(&pfx)
                        {
                            xslt_prefixes.push(pfx);
                        }
                    }
                }

                // Check XInclude `<xi:include href="...">` (or any prefix bound to 2001/XInclude).
                let is_xi_ns = match prefix {
                    Some(p) => xinclude_prefixes
                        .iter()
                        .any(|xp| xp.as_slice().eq_ignore_ascii_case(p)),
                    None => default_ns_xinclude,
                };
                if is_xi_ns
                    && local_name.eq_ignore_ascii_case(b"include")
                    && attrs.iter().any(|(k, _)| k.eq_ignore_ascii_case(b"href"))
                {
                    update_best(
                        &mut best,
                        Finding {
                            tier: Tier::High,
                            construct: "xml.xinclude",
                            context: "xinclude",
                            span: span.clone(),
                        },
                    );
                }

                // Check XSLT `<xsl:stylesheet>` / `<xsl:transform>` + active sink elements.
                let is_xsl_ns = match prefix {
                    Some(p) => xslt_prefixes
                        .iter()
                        .any(|xp| xp.as_slice().eq_ignore_ascii_case(p)),
                    None => default_ns_xslt,
                };
                if is_xsl_ns {
                    if local_name.eq_ignore_ascii_case(b"stylesheet")
                        || local_name.eq_ignore_ascii_case(b"transform")
                    {
                        in_xslt_root = true;
                        // Extension namespace declared directly on stylesheet (`java:`, `php.net/xsl`, `exslt`).
                        let has_exec_ns = attrs.iter().any(|(k, v)| {
                            (k.len() > 6 && k[..6].eq_ignore_ascii_case(b"xmlns:"))
                                && (contains_ci(v, b"xml.apache.org/xalan/java")
                                    || contains_ci(v, b"php.net/xsl")
                                    || contains_ci(v, b"urn:schemas-microsoft-com:xslt"))
                        });
                        if has_exec_ns {
                            update_best(
                                &mut best,
                                Finding {
                                    tier: Tier::High,
                                    construct: "xml.xslt_exec",
                                    context: "xslt",
                                    span: span.clone(),
                                },
                            );
                        }
                    } else if in_xslt_root {
                        if (local_name.eq_ignore_ascii_case(b"include")
                            || local_name.eq_ignore_ascii_case(b"import"))
                            && attrs.iter().any(|(k, v)| {
                                k.eq_ignore_ascii_case(b"href") && has_external_uri_scheme(v)
                            })
                        {
                            update_best(
                                &mut best,
                                Finding {
                                    tier: Tier::High,
                                    construct: "xml.xslt_stylesheet",
                                    context: "xslt",
                                    span: span.clone(),
                                },
                            );
                        } else if let Some((_, sel)) = attrs
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(b"select"))
                            && (contains_ci(sel, b"document(")
                                || contains_ci(sel, b"system-property(")
                                || contains_ci(sel, b"php:function")
                                || contains_ci(sel, b":exec(")
                                || contains_ci(sel, b"getruntime("))
                        {
                            update_best(
                                &mut best,
                                Finding {
                                    tier: Tier::High,
                                    construct: "xml.xslt_exec",
                                    context: "xslt",
                                    span: span.clone(),
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    // Structural entity-expansion dependency graph check (Billion Laughs).
    if is_entity_expansion_bomb(&entities) {
        update_best(
            &mut best,
            Finding {
                tier: Tier::High,
                construct: "xml.entity_expansion",
                context: "dtd",
                span: 0..slice.len(),
            },
        );
    } else if saw_doctype_subset && best.is_none() {
        update_best(
            &mut best,
            Finding {
                tier: Tier::Medium,
                construct: "xml.doctype_internal_subset",
                context: "doctype",
                span: 0..slice.len(),
            },
        );
    }

    if best.as_ref().is_none_or(|b| b.tier < Tier::High)
        && let Some(xpath) = detect_xpath_injection(slice, profile)
    {
        update_best(&mut best, xpath);
    }

    best
}
