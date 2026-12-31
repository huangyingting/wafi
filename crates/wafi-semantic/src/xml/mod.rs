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

use crate::profile::{ByteClass, ByteProfile, contains_ci, head_tail_slices};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};
use lexer::{ExternalId, XmlEvent};

const MAX_SCAN_BYTES: usize = 256 * 1024;
const MAX_ENTITY_NODES: usize = 128;

/// Fast prefilter: XML XXE/XInclude/XSLT requires `<` plus `!`, `:`, or `?`.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    profile.len >= 10
        && profile.has(ByteClass::Lt)
        && profile
            .has_any(ByteClass::Bang as u32 | ByteClass::Colon as u32 | ByteClass::Question as u32)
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

    fn inspect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
        inspect_with_profile(input, profile)
    }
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

fn starts_with_ci(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Allowlist for well-known W3C/Apple PUBLIC DTD declarations: both the PUBLIC
/// identifier AND the SYSTEM URI host/path must match the official W3C/Apple DTD
/// origin (preventing `PUBLIC "-//W3C//DTD HTML ..." "http://evil.com/x.dtd"`).
fn is_trusted_public_dtd(pubid: &[u8], sysid: &[u8]) -> bool {
    let u = sysid.trim_ascii();
    if u.contains(&b'@')
        || u.contains(&b'\\')
        || u.contains(&b'?')
        || u.windows(2).any(|w| w == b"..")
    {
        return false;
    }
    let after_scheme = if starts_with_ci(u, b"http://") {
        &u[7..]
    } else if starts_with_ci(u, b"https://") {
        &u[8..]
    } else {
        return false;
    };
    let is_w3c_pubid = contains_ci(pubid, b"-//w3c//dtd html")
        || contains_ci(pubid, b"-//w3c//dtd xhtml")
        || contains_ci(pubid, b"-//w3c//dtd svg");
    let is_apple_pubid = contains_ci(pubid, b"-//apple//dtd plist")
        || contains_ci(pubid, b"-//apple computer//dtd plist");
    (is_w3c_pubid && starts_with_ci(after_scheme, b"www.w3.org/"))
        || (is_apple_pubid && starts_with_ci(after_scheme, b"www.apple.com/dtds/"))
}

/// Compute entity expansion amplification across the declared internal entity graph.
/// Returns `true` if the graph exhibits cyclic, exponential (Billion Laughs), or
/// high-fanout nested entity expansion.
fn is_entity_expansion_bomb(
    entities: &HashMap<Vec<u8>, Vec<Vec<u8>>>,
    internal_entity_count: usize,
) -> bool {
    if internal_entity_count < 2 || entities.is_empty() {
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
    max_chain_depth >= 16 || (internal_entity_count >= 2 && total_refs >= 4)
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
        // Heuristic without BOM: look for NUL-interleaved `<` (`\x00<` or `<\x00`)
        // across up to 4 KiB so leading UTF-16 whitespace/padding cannot evade it.
        let head = &slice[..slice.len().min(4096)];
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

/// Detect XXE, external DTD, XInclude, XSLT injection, or entity-expansion bombs in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    inspect_with_profile(input, profile).finding
}

fn detect_window(slice: &[u8], profile: &ByteProfile) -> (Option<Finding>, bool) {
    if !maybe_matches(profile) {
        return (None, false);
    }
    let (mut best, mut over_budget) = detect_document(slice);
    // Both readings: whoever pads a document until it looks like UTF-16 must
    // not hide the bytes as sent from a parser that reads them as they are.
    if profile.has(ByteClass::Nul)
        && let Some(decoded) = normalize_utf16_xml(slice)
    {
        let (utf16, over) = detect_document(&decoded);
        over_budget |= over;
        if let Some(mut f) = utf16 {
            f.span.start = f.span.start.min(slice.len());
            f.span.end = f.span.end.min(slice.len()).max(f.span.start);
            update_best(&mut best, f);
        }
    }
    (best, over_budget)
}

/// The findings of one reading of a document.
fn detect_document(slice: &[u8]) -> (Option<Finding>, bool) {
    let mut best: Option<Finding> = None;

    let lexed = lexer::lex(slice);
    let mut over_budget = lexed.over_budget;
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
    let mut internal_entity_count = 0usize;
    let mut saw_doctype_subset = false;
    let mut xinclude_prefixes: Vec<Vec<u8>> = vec![b"xi".to_vec()];
    let mut xslt_prefixes: Vec<Vec<u8>> = vec![b"xsl".to_vec()];
    let mut default_ns_xinclude = false;
    let mut default_ns_xslt = false;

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
                } else if let Some(val) = value {
                    internal_entity_count += 1;
                    let refs = extract_entity_refs(val);
                    if !refs.is_empty() {
                        if entities.len() < MAX_ENTITY_NODES {
                            entities.insert(name.to_ascii_lowercase(), refs);
                        } else {
                            over_budget = true;
                        }
                    }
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
                            if let Some(u) = sysid
                                && has_external_uri_scheme(u)
                                && !is_trusted_public_dtd(pubid, u)
                            {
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
                        .any(|xp| xp.eq_ignore_ascii_case(p)),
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

                // Check XSLT `<xsl:stylesheet>` / `<xsl:transform>` + active sink elements
                // (also catch standalone `<xsl:import>` / `<xsl:include>` / `<xsl:* select="document(...)">`
                // in fragments or tail windows where `<xsl:stylesheet>` is outside the window).
                let is_xsl_ns = match prefix {
                    Some(p) => xslt_prefixes.iter().any(|xp| xp.eq_ignore_ascii_case(p)),
                    None => default_ns_xslt,
                };
                if is_xsl_ns {
                    if local_name.eq_ignore_ascii_case(b"stylesheet")
                        || local_name.eq_ignore_ascii_case(b"transform")
                    {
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
                    } else if (local_name.eq_ignore_ascii_case(b"include")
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

    // Structural entity-expansion dependency graph check (Billion Laughs).
    if is_entity_expansion_bomb(&entities, internal_entity_count) {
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

    (best, over_budget)
}

pub fn inspect_with_profile(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    if !maybe_matches(profile) {
        return AnalysisOutcome::default();
    }
    let (head, tail) = head_tail_slices(input, MAX_SCAN_BYTES);
    let (mut best, mut over_budget) = if tail.is_none() {
        detect_window(head, profile)
    } else {
        let hp = profile.head_profile(input, MAX_SCAN_BYTES);
        detect_window(head, &hp)
    };
    let mut incomplete = None;
    if let Some((tail_offset, tail_slice)) = tail {
        if best.as_ref().is_none_or(|b| b.tier < Tier::High) {
            let tp = profile.tail_profile(input, MAX_SCAN_BYTES);
            let (tf, tob) = detect_window(tail_slice, &tp);
            over_budget |= tob;
            if let Some(mut tf) = tf {
                tf.span = (tf.span.start + tail_offset).min(input.len())
                    ..(tf.span.end + tail_offset).min(input.len());
                update_best(&mut best, tf);
            }
        }
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Xml),
            reason: "scan_bytes_truncated",
            scanned_bytes: head.len() + tail_slice.len(),
            input_bytes: input.len(),
        });
    }
    if over_budget && incomplete.is_none() {
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Xml),
            reason: "token_budget",
            scanned_bytes: input.len().min(MAX_SCAN_BYTES),
            input_bytes: input.len(),
        });
    }
    AnalysisOutcome {
        finding: best,
        incomplete,
    }
}
