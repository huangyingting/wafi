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

/// Fast prefilter: XML XXE/XInclude/XSLT requires `<` plus `!` (DOCTYPE/ENTITY),
/// `:` (XInclude/XSLT namespace), or `?` (`<?xml-stylesheet`, `<?xml ... encoding="UTF-7"?>`).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    profile.len >= 10
        && profile.has(ByteClass::Lt)
        && profile
            .has_any(ByteClass::Bang as u32 | ByteClass::Colon as u32 | ByteClass::OpPunct as u32)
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

/// Detect XXE, external DTD, XInclude, XSLT injection, or entity-expansion bombs in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if !maybe_matches(profile) {
        return None;
    }
    let slice = &input[..input.len().min(MAX_SCAN_BYTES)];
    let lexed = lexer::lex(slice);

    let mut best: Option<Finding> = None;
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

    best
}
