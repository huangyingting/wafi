//! Lookup and expression-language injection (Log4j `${…}`, Java EL, SpEL,
//! OGNL): evaluates nested Log4j lookup expressions *statically* (no I/O,
//! iterative, bounded) and judges the resolved result for JNDI sinks and
//! JVM/OGNL code-execution gadgets.

use crate::decode::decode_base64_slice;
use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};

const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_EVAL_PASSES: usize = 16;
const MAX_EXPANSIONS: usize = 128;
const MAX_RESOLVED_BYTES: usize = 8 * 1024;

/// Fast prefilter: lookups and EL/SpEL/OGNL require `{` plus `$`, `#`, or `%`.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    profile.len >= 4
        && profile.has(ByteClass::Brace)
        && profile
            .has_any(ByteClass::Dollar as u32 | ByteClass::Hash as u32 | ByteClass::Percent as u32)
}

pub struct LookupAnalyser;

impl Analyser for LookupAnalyser {
    fn language(&self) -> Language {
        Language::Lookup
    }

    fn maybe_matches(&self, profile: &ByteProfile) -> bool {
        maybe_matches(profile)
    }

    fn detect(&self, input: &[u8]) -> Option<Finding> {
        detect(input)
    }
}

struct EvalResult {
    resolved: Vec<u8>,
    expansions: usize,
    obfuscated_ops: usize,
    over_budget: bool,
}

/// Evaluate innermost `${…}` Log4j lookups iteratively, bottom-up, with no
/// recursion and strict expansion/byte budgets.
fn static_eval_log4j(input: &[u8]) -> EvalResult {
    let mut buf = input.to_vec();
    let mut expansions = 0usize;
    let mut obfuscated_ops = 0usize;
    let mut over_budget = false;

    for _pass in 0..MAX_EVAL_PASSES {
        let mut changed = false;
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;

        while i < buf.len() {
            // Look for an innermost `${...}` containing no nested `${`.
            if i + 2 < buf.len()
                && buf[i] == b'$'
                && buf[i + 1] == b'{'
                && let Some((end, is_innermost)) = find_innermost_close(&buf, i + 2)
                && is_innermost
            {
                let inner = &buf[i + 2..end];
                if let Some((replacement, is_obf)) = eval_one_lookup(inner) {
                    expansions += 1;
                    if is_obf {
                        obfuscated_ops += 1;
                    }
                    if expansions > MAX_EXPANSIONS
                        || out.len().saturating_add(replacement.len()) > MAX_RESOLVED_BYTES
                    {
                        over_budget = true;
                        break;
                    }
                    out.extend_from_slice(&replacement);
                    changed = true;
                    i = end + 1;
                    continue;
                }
            }
            if out.len() >= MAX_RESOLVED_BYTES {
                over_budget = true;
                break;
            }
            out.push(buf[i]);
            i += 1;
        }

        if over_budget {
            break;
        }
        buf = out;
        if !changed {
            break;
        }
    }

    EvalResult {
        resolved: buf,
        expansions,
        obfuscated_ops,
        over_budget,
    }
}

/// Find the closing `}` starting from `start` (right after `${`).
/// Returns `(close_idx, true)` if no nested `${` appears before `}`.
fn find_innermost_close(buf: &[u8], start: usize) -> Option<(usize, bool)> {
    let mut i = start;
    while i < buf.len() {
        if i + 1 < buf.len() && buf[i] == b'$' && buf[i + 1] == b'{' {
            return Some((i, false));
        }
        if buf[i] == b'}' {
            return Some((i, true));
        }
        i += 1;
    }
    None
}

/// Evaluate a single innermost Log4j lookup body `prefix:rest`.
/// Returns `(replacement_bytes, counts_as_obfuscation)`.
fn eval_one_lookup(inner: &[u8]) -> Option<(Vec<u8>, bool)> {
    let colon = inner.iter().position(|&b| b == b':')?;
    let prefix = &inner[..colon];
    let rest = &inner[colon + 1..];

    // `${::-X}` or `${:anything:-X}` — empty/default fallback trick.
    if prefix.is_empty() {
        if let Some(default) = extract_default(rest) {
            return Some((default.to_vec(), true));
        }
        return None;
    }

    if prefix.eq_ignore_ascii_case(b"lower") {
        let lowered: Vec<u8> = rest.iter().map(|b| b.to_ascii_lowercase()).collect();
        return Some((lowered, true));
    }
    if prefix.eq_ignore_ascii_case(b"upper") {
        let uppered: Vec<u8> = rest.iter().map(|b| b.to_ascii_uppercase()).collect();
        return Some((uppered, true));
    }
    if prefix.eq_ignore_ascii_case(b"base64") {
        if let Some(decoded) = decode_base64_slice(rest) {
            return Some((decoded, true));
        }
        return None;
    }

    // Known Log4j lookups with `:-default` fallback (e.g. `${env:NO_SUCH:-j}`).
    if is_log4j_lookup_prefix(prefix)
        && let Some(default) = extract_default(rest)
    {
        return Some((default.to_vec(), true));
    }

    None
}

fn is_log4j_lookup_prefix(prefix: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"env",
        b"sys",
        b"java",
        b"ctx",
        b"main",
        b"bundle",
        b"date",
        b"docker",
        b"event",
        b"jvmrunargs",
        b"k8s",
        b"kubernetes",
        b"log4j",
        b"map",
        b"marker",
        b"sd",
        b"spring",
        b"web",
    ];
    PREFIXES.iter().any(|p| prefix.eq_ignore_ascii_case(p))
}

/// Extract `default` from `key:-default` (Log4j StrSubstitutor syntax).
fn extract_default(rest: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    while i + 1 < rest.len() {
        if rest[i] == b':' && rest[i + 1] == b'-' {
            return Some(&rest[i + 2..]);
        }
        i += 1;
    }
    None
}

/// Find the first case-insensitive ASCII needle inside `haystack`.
fn find_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// Check whether `expr` inside `${…}` is a JNDI lookup.
fn check_jndi(buf: &[u8]) -> Option<(Tier, &'static str, usize, usize)> {
    const SCHEMES: &[&[u8]] = &[
        b"ldap:", b"ldaps:", b"rmi:", b"dns:", b"iiop:", b"corba:", b"nis:", b"nds:", b"http:",
        b"https:",
    ];
    let mut i = 0;
    while i + 7 <= buf.len() {
        if buf[i] == b'$' && buf[i + 1] == b'{' && buf[i + 2..i + 7].eq_ignore_ascii_case(b"jndi:")
        {
            let body_start = i + 2;
            let body_end = buf[body_start..]
                .iter()
                .position(|&b| b == b'}')
                .map(|rel| body_start + rel)
                .unwrap_or(buf.len());
            let target = &buf[body_start + 5..body_end];
            if SCHEMES
                .iter()
                .any(|s| target.len() >= s.len() && target[..s.len()].eq_ignore_ascii_case(s))
            {
                return Some((Tier::High, "lookup.jndi", i, body_end.min(buf.len())));
            }
            return Some((Tier::Medium, "lookup.jndi", i, body_end.min(buf.len())));
        }
        i += 1;
    }
    None
}

/// Scan `${…}`, `#{…}`, `%{…}` expressions for EL / SpEL / OGNL code execution gadgets.
fn check_el_gadgets(buf: &[u8]) -> Option<(Tier, &'static str, usize, usize)> {
    const HIGH_GADGETS: &[&[u8]] = &[
        b"java.lang.runtime",
        b"java.lang.processbuilder",
        b"getruntime",
        b"processbuilder",
        b"scriptenginemanager",
        b"javax.script.",
        b"class.forname",
        b"#_memberaccess",
        b"ognlcontext",
        b"defaultmemberaccess",
        b"java.lang.system",
        b"new java.io.",
        b"exec(",
        b"getclass().forname",
        b"getclass().getclassloader",
        b"t(java.lang.",
        b"t(org.springframework.",
        b"''.getclass(",
        b"\"\".getclass(",
    ];

    let mut i = 0;
    while i + 3 < buf.len() {
        let is_delim = (buf[i] == b'$' || buf[i] == b'#' || buf[i] == b'%') && buf[i + 1] == b'{';
        if !is_delim {
            i += 1;
            continue;
        }
        // Scan balanced braces up to a bounded window.
        let mut depth = 1usize;
        let mut j = i + 2;
        let limit = (i + 2048).min(buf.len());
        while j < limit && depth > 0 {
            if buf[j] == b'{' {
                depth += 1;
            } else if buf[j] == b'}' {
                depth -= 1;
            }
            j += 1;
        }
        let expr = &buf[i + 2..j.saturating_sub(usize::from(depth == 0))];
        for gadget in HIGH_GADGETS {
            if find_ci(expr, gadget).is_some() {
                return Some((Tier::High, "lookup.code_exec", i, j));
            }
        }
        // If no gadget appeared in `buf[i + 2..j]`, none can appear in any sub-block
        // strictly contained inside it; advance past the scanned window (leaving a
        // small overlap only when truncated at `limit` so a gadget cannot straddle it).
        i = if depth == 0 || j >= buf.len() {
            j
        } else {
            j.saturating_sub(32).max(i + 2)
        };
    }
    None
}

/// Detect Log4j, Java EL, SpEL, or OGNL injection in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    if input.len() > MAX_INPUT_BYTES {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "lookup.over_budget",
            context: "raw",
            span: 0..input.len(),
        });
    }
    let profile = ByteProfile::of(input);
    if !maybe_matches(&profile) {
        return None;
    }

    // Check raw input first for direct JNDI or EL/SpEL/OGNL gadgets.
    if let Some((tier, construct, start, end)) = check_jndi(input) {
        return Some(Finding {
            tier,
            construct,
            context: "log4j",
            span: start..end,
        });
    }
    if let Some((tier, construct, start, end)) = check_el_gadgets(input) {
        return Some(Finding {
            tier,
            construct,
            context: "el",
            span: start..end,
        });
    }

    // Run bounded static evaluation for nested Log4j obfuscations.
    let eval = static_eval_log4j(input);
    if eval.expansions > 0 {
        if let Some((tier, construct, _, _)) = check_jndi(&eval.resolved) {
            return Some(Finding {
                tier,
                construct,
                context: "log4j_resolved",
                span: 0..input.len(),
            });
        }
        if let Some((tier, construct, _, _)) = check_el_gadgets(&eval.resolved) {
            return Some(Finding {
                tier,
                construct,
                context: "el_resolved",
                span: 0..input.len(),
            });
        }
        // Multiple nested Log4j obfuscation ops (e.g. `${${lower:j}...`) even if
        // truncated or using an unusual scheme.
        if eval.obfuscated_ops >= 2
            || (eval.obfuscated_ops >= 1 && find_ci(&eval.resolved, b"jndi").is_some())
        {
            return Some(Finding {
                tier: Tier::Medium,
                construct: "lookup.obfuscated",
                context: "log4j_resolved",
                span: 0..input.len(),
            });
        }
    }

    if eval.over_budget {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "lookup.over_budget",
            context: "log4j_resolved",
            span: 0..input.len(),
        });
    }

    None
}
