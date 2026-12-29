//! XML / XXE semantic analyser: detects external entity declarations
//! (`<!ENTITY ... SYSTEM|PUBLIC>`), external DTDs (`<!DOCTYPE ... SYSTEM|PUBLIC>`),
//! XInclude (`xi:include`), and billion-laughs entity-expansion chains.

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};

const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_DECLS: usize = 512;

/// Fast prefilter: XML XXE/XInclude requires `<` plus `!` (DOCTYPE/ENTITY) or
/// `:` (XInclude namespace).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    profile.len >= 10
        && profile.has(ByteClass::Lt)
        && profile.has_any(ByteClass::Bang as u32 | ByteClass::Colon as u32)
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
}

fn contains_word_ci(haystack: &[u8], word: &[u8]) -> bool {
    if word.is_empty() || haystack.len() < word.len() {
        return false;
    }
    let mut i = 0;
    while i + word.len() <= haystack.len() {
        if haystack[i..i + word.len()].eq_ignore_ascii_case(word) {
            let before_ok = i == 0 || !haystack[i - 1].is_ascii_alphanumeric();
            let after_ok = i + word.len() == haystack.len()
                || !haystack[i + word.len()].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Find the end of an XML declaration `<!...>` respecting quotes and `[...]`.
fn find_decl_end(input: &[u8], start: usize) -> usize {
    let mut i = start;
    let mut in_quote: Option<u8> = None;
    let mut bracket_depth = 0usize;

    while i < input.len() {
        let b = input[i];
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
    input.len()
}

/// Detect XXE, external DTD, XInclude, or entity-expansion bombs in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    if input.len() > MAX_INPUT_BYTES {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "xml.over_budget",
            context: "xml",
            span: 0..input.len(),
        });
    }
    let profile = ByteProfile::of(input);
    if !maybe_matches(&profile) {
        return None;
    }

    let mut best: Option<Finding> = None;
    let mut decls = 0usize;
    let mut entity_decls = 0usize;
    let mut entity_refs_in_decls = 0usize;
    let mut saw_doctype_subset = false;
    let mut i = 0usize;

    while i < input.len() {
        if decls >= MAX_DECLS {
            update_best(
                &mut best,
                Finding {
                    tier: Tier::Medium,
                    construct: "xml.over_budget",
                    context: "xml",
                    span: 0..input.len(),
                },
            );
            break;
        }
        if input[i] != b'<' {
            i += 1;
            continue;
        }

        // Skip XML comments `<!-- ... -->`.
        if input[i..].starts_with(b"<!--") {
            let end = input[i + 4..]
                .windows(3)
                .position(|w| w == b"-->")
                .map(|r| i + 4 + r + 3)
                .unwrap_or(input.len());
            i = end;
            continue;
        }

        // `<!ENTITY ...>`
        if i + 8 < input.len() && input[i..i + 8].eq_ignore_ascii_case(b"<!entity") {
            let end = find_decl_end(input, i + 8);
            let body = &input[i + 8..end];
            decls += 1;
            entity_decls += 1;

            if contains_word_ci(body, b"system") || contains_word_ci(body, b"public") {
                update_best(
                    &mut best,
                    Finding {
                        tier: Tier::High,
                        construct: "xml.xxe_external_entity",
                        context: "entity",
                        span: i..end,
                    },
                );
            } else {
                // Count entity references `&name;` inside entity value (billion laughs).
                let refs = body
                    .windows(2)
                    .filter(|w| w[0] == b'&' && w[1].is_ascii_alphabetic())
                    .count();
                entity_refs_in_decls += refs;
            }
            i = end;
            continue;
        }

        // `<!DOCTYPE ...>`
        if i + 9 < input.len() && input[i..i + 9].eq_ignore_ascii_case(b"<!doctype") {
            // Inspect only the header before `[` so we still descend into `[ <!ENTITY ...> ]`.
            let subset_pos = input[i + 9..]
                .iter()
                .position(|&b| b == b'[' || b == b'>')
                .map(|r| i + 9 + r)
                .unwrap_or(input.len());
            let header = &input[i + 9..subset_pos];
            decls += 1;

            if contains_word_ci(header, b"system") || contains_word_ci(header, b"public") {
                // Exclude standard HTML/XHTML/SVG public doctypes like `<!DOCTYPE html PUBLIC "-//W3C//DTD ...">`.
                let has_external_uri = contains_ci(header, b"file:")
                    || contains_ci(header, b"http://")
                    || contains_ci(header, b"https://")
                    || contains_ci(header, b"ftp://")
                    || contains_ci(header, b"php://")
                    || contains_ci(header, b"expect://")
                    || contains_ci(header, b"gopher://")
                    || contains_ci(header, b"jar://");
                let is_w3c_html = contains_ci(header, b"-//w3c//dtd html")
                    || contains_ci(header, b"-//w3c//dtd xhtml");
                if !is_w3c_html && (has_external_uri || contains_word_ci(header, b"system")) {
                    update_best(
                        &mut best,
                        Finding {
                            tier: Tier::High,
                            construct: "xml.xxe_external_dtd",
                            context: "doctype",
                            span: i..subset_pos,
                        },
                    );
                }
            }

            if subset_pos < input.len() && input[subset_pos] == b'[' {
                saw_doctype_subset = true;
                i = subset_pos + 1;
            } else {
                i = (subset_pos + 1).min(input.len());
            }
            continue;
        }

        // XInclude: `<xi:include ... href=...>` or `http://www.w3.org/2001/XInclude`
        if i + 11 < input.len() && input[i..i + 11].eq_ignore_ascii_case(b"<xi:include") {
            let end = find_decl_end(input, i + 11);
            if contains_ci(&input[i..end], b"href") {
                update_best(
                    &mut best,
                    Finding {
                        tier: Tier::High,
                        construct: "xml.xinclude",
                        context: "xinclude",
                        span: i..end,
                    },
                );
            }
            decls += 1;
            i = end;
            continue;
        }

        i += 1;
    }

    // Billion-laughs / quadratic blowup: multiple ENTITY definitions expanding other entities.
    if entity_decls >= 3 && entity_refs_in_decls >= 4 {
        update_best(
            &mut best,
            Finding {
                tier: Tier::High,
                construct: "xml.entity_expansion",
                context: "entity",
                span: 0..input.len(),
            },
        );
    } else if saw_doctype_subset && entity_decls >= 1 {
        update_best(
            &mut best,
            Finding {
                tier: Tier::Medium,
                construct: "xml.doctype_internal_subset",
                context: "doctype",
                span: 0..input.len(),
            },
        );
    }

    best
}
