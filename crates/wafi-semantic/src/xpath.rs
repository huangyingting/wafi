//! XPath 1.0 / 2.0 injection semantic analyser (`Language::XPath`).
//!
//! Distinguishes injection breakouts (`'] | //user/* | '`, `' or count(//user)=1 or 'a'='b`,
//! `ancestor::*/password`) at `Tier::High` (`xpath.injection`) from standalone complete
//! XPath queries (`//div[@class='item']/a[contains(@href,'x')]`) at `Tier::Medium`
//! (`xpath.query_standalone`).

use crate::profile::{ByteClass, ByteProfile, has_local_telemetry_noise, scan_with_head_tail};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

const MAX_SCAN_BYTES: usize = 16 * 1024;

/// Fast prefilter: XPath requires structural axis/path/predicate punctuation
/// (`//`, `::`, `[...]`, `|`, `(`).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 8 {
        return false;
    }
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

pub struct XPathAnalyser;

impl Analyser for XPathAnalyser {
    fn language(&self) -> Language {
        Language::XPath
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

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn is_xpath_descendant_at(slice: &[u8], idx: usize) -> bool {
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
    let mut j = idx + 3;
    while j < slice.len() && (slice[j].is_ascii_alphanumeric() || matches!(slice[j], b'_' | b'-')) {
        j += 1;
    }
    if j + 1 < slice.len() && slice[j] == b'.' && slice[j + 1].is_ascii_alphabetic() {
        return false;
    }
    // The token after a valid XPath node name must be an XPath delimiter (not random ciphertext symbols).
    if let Some(&after) = slice.get(j)
        && !matches!(
            after,
            b'/' | b'['
                | b']'
                | b'|'
                | b' '
                | b'\t'
                | b'\r'
                | b'\n'
                | b'\''
                | b'"'
                | b')'
                | b'('
                | b'='
                | b'<'
                | b'>'
        )
    {
        return false;
    }
    true
}

/// Whether the union operand at `start` (a `/`) is a well-formed XPath
/// location path (`//name`, `/*`, `//a/b[...]`, `//text()`) that ends where an
/// injected union can end: the end of the value, another `|`, a quote that
/// re-opens the host string, or a following `and` / `or`. Random telemetry
/// symbol soup (`|//W]((4&1k`, `|/*[T]<g`) fails it by structure, so no noise
/// exemption is needed (#159).
fn union_operand_is_location_path(slice: &[u8], start: usize) -> bool {
    const MAX_PREDICATE: usize = 256;
    let len = slice.len();
    let mut k = start;
    let mut steps = 0usize;
    while slice.get(k) == Some(&b'/') {
        k += 1;
        if slice.get(k) == Some(&b'/') {
            k += 1;
        }
        if slice.get(k) == Some(&b'@') {
            k += 1;
        }
        match slice.get(k) {
            Some(b'*') => k += 1,
            Some(&c) if c.is_ascii_alphabetic() || c == b'_' => {
                while k < len
                    && (slice[k].is_ascii_alphanumeric()
                        || matches!(slice[k], b'_' | b'-' | b'.' | b':'))
                {
                    k += 1;
                }
                if slice[k..].starts_with(b"()") {
                    k += 2;
                }
            }
            Some(b'.') => {
                k += 1;
                if slice.get(k) == Some(&b'.') {
                    k += 1;
                }
            }
            _ => return false,
        }
        steps += 1;
        while slice.get(k) == Some(&b'[') {
            let limit = (k + MAX_PREDICATE).min(len);
            let mut depth = 0usize;
            let mut quote: Option<u8> = None;
            loop {
                if k >= limit {
                    // A predicate left open at the end of the value re-opens
                    // the host's own (`| //a['`); one cut off by the bound does not.
                    return k == len;
                }
                let b = slice[k];
                k += 1;
                match quote {
                    Some(q) if b == q => quote = None,
                    Some(_) => {}
                    None => match b {
                        b'\'' | b'"' => quote = Some(b),
                        b'[' => depth += 1,
                        b']' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        b'\r' | b'\n' => return false,
                        _ => {}
                    },
                }
            }
        }
    }
    if steps == 0 {
        return false;
    }
    let mut m = k;
    while m < len && matches!(slice[m], b' ' | b'\t') {
        m += 1;
    }
    match slice.get(m) {
        None | Some(b'|' | b'\'' | b'"') => true,
        Some(_) if m > k => {
            let rest = &slice[m..];
            [&b"or"[..], b"and"].iter().any(|kw| {
                rest.len() >= kw.len()
                    && rest[..kw.len()].eq_ignore_ascii_case(kw)
                    && rest
                        .get(kw.len())
                        .is_none_or(|&c| !c.is_ascii_alphanumeric() && c != b'_')
            })
        }
        Some(_) => false,
    }
}

/// Check whether `slice` is a standalone, well-formed XPath selector expression
/// (starts directly with `/` or `//`, balanced brackets/parens/quotes, no breakout).
fn looks_like_standalone_xpath(slice: &[u8]) -> bool {
    let trimmed = slice.trim_ascii();
    if !trimmed.starts_with(b"/") {
        return false;
    }
    let mut brackets = 0i32;
    let mut parens = 0i32;
    let mut in_quote: Option<u8> = None;
    for &b in trimmed {
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => in_quote = Some(b),
            b'[' => brackets += 1,
            b']' => {
                brackets -= 1;
                if brackets < 0 {
                    return false;
                }
            }
            b'(' => parens += 1,
            b')' => {
                parens -= 1;
                if parens < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    in_quote.is_none() && brackets == 0 && parens == 0
}

fn apply_local_noise_policy(slice: &[u8], mut finding: Finding) -> Option<Finding> {
    if has_local_telemetry_noise(slice, finding.span.clone()) {
        // #159: never silently discard High on noise; demote Medium -> Low only.
        if finding.tier == Tier::Medium {
            finding.tier = Tier::Low;
        }
    }
    Some(finding)
}

fn detect_window(slice: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if !maybe_matches(profile) {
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

    // 1. Explicit XPath axes (`ancestor::*`, `descendant::user`, `child::node()`).
    if profile.has(ByteClass::Colon) && slice.windows(2).any(|w| w == b"::") {
        for axis in XPATH_AXES {
            if let Some(pos) = slice
                .windows(axis.len())
                .position(|w| w.eq_ignore_ascii_case(axis))
            {
                let after = slice.get(pos + axis.len()).copied();
                if after.is_some_and(|b| b == b'*' || b.is_ascii_alphabetic())
                    && (profile.has_quote()
                        || profile.has(ByteClass::Bracket)
                        || profile.has(ByteClass::Slash)
                        || profile.has(ByteClass::Pipe)
                        || after == Some(b'*'))
                {
                    let span = pos..(pos + axis.len() + 1).min(slice.len());
                    return apply_local_noise_policy(
                        slice,
                        Finding {
                            tier: Tier::High,
                            construct: "xpath.injection",
                            context: "xpath",
                            span,
                        },
                    );
                }
            }
        }
    }

    // 2. XPath union with root/descendant path (`'] | //user/* | '`, `1] | //password | //a[1`).
    if profile.has(ByteClass::Pipe) && profile.has(ByteClass::Slash) {
        for i in 0..slice.len().saturating_sub(2) {
            if slice[i] == b'|' {
                let mut j = i + 1;
                while j < slice.len() && slice[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + 1 < slice.len() && slice[j] == b'/' {
                    let is_xpath_path = (is_xpath_descendant_at(slice, j)
                        || (slice[j + 1] == b'*'
                            && slice.get(j + 2).is_none_or(|&c| {
                                matches!(c, b'/' | b'[' | b'|' | b' ' | b'\t' | b'\'' | b'"')
                            })))
                        && union_operand_is_location_path(slice, j);
                    if is_xpath_path {
                        let span = i..(j + 2).min(slice.len());
                        // Structure, not surrounding noise, decides: the attacker
                        // writes both sides of the `|` (#159).
                        return Some(Finding {
                            tier: Tier::High,
                            construct: "xpath.injection",
                            context: "xpath",
                            span,
                        });
                    }
                }
            }
        }
    }

    // 3. XPath function calls combined with XPath path or quote/predicate breakout.
    if profile.has(ByteClass::Paren) {
        let mut distinctive_hits = 0usize;
        let mut generic_hits = 0usize;
        let mut first_pos = 0usize;
        let mut last_pos = 0usize;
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
                last_pos = (p + 2).min(slice.len());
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
                (0..slice.len().saturating_sub(2)).any(|idx| is_xpath_descendant_at(slice, idx));
            let has_xpath_wildcard =
                slice.windows(2).any(|w| w == b"/*") && !slice.windows(2).any(|w| w == b"*/");
            let has_pred_breakout = slice.windows(2).any(|w| w == b"']" || w == b"\"]");
            let has_xpath_bool_tautology = (contains_ci(slice, b"or true()")
                || contains_ci(slice, b"or count(")
                || contains_ci(slice, b"and count(")
                || contains_ci(slice, b"and string-length(")
                || contains_ci(slice, b"and substring(")
                || contains_ci(slice, b"and starts-with(")
                || contains_ci(slice, b"and contains(")
                || contains_ci(slice, b"and local-name(")
                || contains_ci(slice, b"or name()="))
                && (profile.has_quote() || profile.has(ByteClass::Bracket));

            if has_xpath_bool_tautology
                || (has_pred_breakout && func_hits >= 1)
                || (distinctive_hits >= 1
                    && func_hits >= 2
                    && (profile.has_quote() || profile.has(ByteClass::Bracket)))
                || has_xpath_descendant
                || has_xpath_wildcard
            {
                let is_breakout = has_xpath_bool_tautology || !looks_like_standalone_xpath(slice);
                let (tier, construct) = if is_breakout {
                    (Tier::High, "xpath.injection")
                } else {
                    (Tier::Medium, "xpath.query_standalone")
                };
                return apply_local_noise_policy(
                    slice,
                    Finding {
                        tier,
                        construct,
                        context: "xpath",
                        span: first_pos..last_pos.max(first_pos),
                    },
                );
            }
        }
    }

    // 4. Predicate quote-breakout into XPath path (`']//*`, `']/*`).
    if profile.has_quote() && profile.has(ByteClass::Bracket) && profile.has(ByteClass::Slash) {
        for &pat in &[b"']//" as &[u8], b"\"]//", b"']/*", b"\"]/*"] {
            if let Some(pos) = slice.windows(pat.len()).position(|w| w == pat) {
                return apply_local_noise_policy(
                    slice,
                    Finding {
                        tier: Tier::High,
                        construct: "xpath.injection",
                        context: "xpath",
                        span: pos..(pos + pat.len()),
                    },
                );
            }
        }
    }

    None
}

/// Detect XPath 1.0/2.0 injection in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    inspect_with_profile(input, profile).finding
}

pub fn inspect_with_profile(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    if !maybe_matches(profile) {
        return AnalysisOutcome::default();
    }
    let (finding, truncated) = scan_with_head_tail(input, profile, MAX_SCAN_BYTES, detect_window);
    let incomplete = truncated.map(|scanned_bytes| IncompleteInspection {
        language: Some(Language::XPath),
        reason: "scan_bytes_truncated",
        scanned_bytes,
        input_bytes: input.len(),
    });
    AnalysisOutcome {
        finding,
        incomplete,
    }
}
