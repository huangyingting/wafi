//! Lookup and expression-language injection (Log4j `${…}`, Java EL, SpEL,
//! OGNL): evaluates nested Log4j lookup expressions *statically* (no I/O,
//! iterative, bounded) and judges the resolved result for JNDI sinks and
//! JVM/OGNL code-execution gadgets.

use crate::decode::decode_base64_slice;
use crate::profile::{ByteClass, ByteProfile, find_byte, find_byte2, find_ci, head_tail_slices};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;
const MAX_EVAL_PASSES: usize = 16;
const MAX_EXPANSIONS: usize = 128;
const MAX_RESOLVED_BYTES: usize = 16 * 1024;

/// Fast prefilter: lookups and EL/SpEL/OGNL require `{` plus `$`/`#`/`%`, OR
/// `.` paired with alphabetic characters (for bare SpEL `T(java.lang.Runtime)` and
/// Java ClassLoader bean-binding like `class.module.classLoader`).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 4 {
        return false;
    }
    if profile.has(ByteClass::Brace)
        && profile
            .has_any(ByteClass::Dollar as u32 | ByteClass::Hash as u32 | ByteClass::Percent as u32)
    {
        return true;
    }
    profile.has(ByteClass::Dot)
        && profile.has_alpha()
        && (profile.len >= 16
            || profile.has_any(
                ByteClass::Paren as u32 | ByteClass::Bracket as u32 | ByteClass::Equals as u32,
            ))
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

    fn detect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> Option<Finding> {
        detect_with_profile(input, profile)
    }

    fn inspect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
        inspect_with_profile(input, profile)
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
    // Java SimpleDateFormat literal quoting: `${date:'j'}` -> `j`.
    if prefix.eq_ignore_ascii_case(b"date")
        && rest.len() >= 2
        && rest[0] == b'\''
        && rest[rest.len() - 1] == b'\''
    {
        return Some((rest[1..rest.len() - 1].to_vec(), true));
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

/// Check whether `expr` inside `${…}` is a JNDI lookup.
fn check_jndi(buf: &[u8]) -> Option<(Tier, &'static str, usize, usize)> {
    const SCHEMES: &[&[u8]] = &[
        b"ldap:", b"ldaps:", b"rmi:", b"dns:", b"iiop:", b"corba:", b"nis:", b"nds:", b"http:",
        b"https:",
    ];
    let mut i = 0;
    while i + 7 <= buf.len() {
        // Only a `{` at `i + 1` starts a candidate: jump to the next one.
        match find_byte(&buf[i + 1..buf.len() - 5], b'{') {
            Some(k) => i += k,
            None => break,
        }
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
        match find_byte(&buf[i + 1..buf.len() - 2], b'{') {
            Some(k) => i += k,
            None => break,
        }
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

/// Check whether `${…}` uses a dangerous Apache Commons Text `StringSubstitutor`
/// lookup (`script:`, `dns:`, `url:` — CVE-2022-42889 / Text4Shell).
fn check_text4shell(buf: &[u8]) -> Option<(Tier, &'static str, usize, usize)> {
    const PREFIXES: &[&[u8]] = &[b"script:", b"dns:", b"url:"];
    let mut i = 0;
    while i + 6 <= buf.len() {
        match find_byte(&buf[i + 1..buf.len() - 4], b'{') {
            Some(k) => i += k,
            None => break,
        }
        if buf[i] == b'$' && buf[i + 1] == b'{' {
            let body_start = i + 2;
            let body_end = buf[body_start..]
                .iter()
                .position(|&b| b == b'}')
                .map(|rel| body_start + rel)
                .unwrap_or(buf.len());
            let body = &buf[body_start..body_end];
            for p in PREFIXES {
                if body.len() > p.len() && body[..p.len()].eq_ignore_ascii_case(p) {
                    let arg = &body[p.len()..];
                    // Require a real sub-specifier (`:` or `|` or `://`), avoiding benign `${url:foo}`.
                    if arg.contains(&b':') || arg.contains(&b'|') {
                        return Some((Tier::High, "lookup.text4shell", i, body_end.min(buf.len())));
                    }
                }
            }
            i = body_end.min(buf.len());
            continue;
        }
        i += 1;
    }
    None
}

/// Check bare SpEL expressions (e.g. Spring Cloud Function `routing-expression`
/// header `T(java.lang.Runtime).getRuntime().exec(...)`) and Java ClassLoader
/// bean-binding paths (`class.module.classLoader...`) in a single pass.
fn check_bare_jvm_gadgets(
    buf: &[u8],
    profile: &ByteProfile,
) -> Option<(Tier, &'static str, usize, usize)> {
    if buf.len() < 15 || !profile.has(ByteClass::Dot) || !profile.has_alpha() {
        return None;
    }
    let has_paren = profile.has(ByteClass::Paren);
    // Only `(` and `.` start a gadget: jump between them.
    let paren = if has_paren { b'(' } else { b'.' };
    let mut i = 0;
    while i < buf.len() {
        match find_byte2(&buf[i..], paren, b'.') {
            Some(k) => i += k,
            None => break,
        }
        let b = buf[i];
        if has_paren && b == b'(' && i > 0 && (buf[i - 1] == b't' || buf[i - 1] == b'T') {
            let start = i - 1;
            let rest = &buf[start..];
            for g in [
                b"t(java.lang.runtime)".as_slice(),
                b"t(java.lang.processbuilder)",
                b"t(java.lang.system)",
                b"t(javax.script.",
                b"t(org.springframework.",
            ] {
                if rest.len() >= g.len() && rest[..g.len()].eq_ignore_ascii_case(g) {
                    return Some((Tier::High, "lookup.code_exec", start, start + g.len()));
                }
            }
        } else if b == b'.' && i >= 5 {
            // `class.module.classloader` (`class` immediately precedes `.`)
            if buf[i - 5..i].eq_ignore_ascii_case(b"class") {
                let start = i - 5;
                let rest = &buf[start..];
                let g = b"class.module.classloader";
                if rest.len() >= g.len() && rest[..g.len()].eq_ignore_ascii_case(g) {
                    return Some((Tier::High, "lookup.code_exec", start, start + g.len()));
                }
            }
            // `classloader.resources.` / `classloader.urls[` (`classloader` precedes `.`)
            if i >= 11 && buf[i - 11..i].eq_ignore_ascii_case(b"classloader") {
                let start = i - 11;
                let rest = &buf[start..];
                for g in [b"classloader.resources.".as_slice(), b"classloader.urls["] {
                    if rest.len() >= g.len() && rest[..g.len()].eq_ignore_ascii_case(g) {
                        return Some((Tier::High, "lookup.code_exec", start, start + g.len()));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// Detect Log4j, Text4Shell, Java EL, SpEL, or OGNL injection in `input`.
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
    let has_brace = profile.has(ByteClass::Brace);
    let has_dollar_brace = has_brace && profile.has(ByteClass::Dollar);

    // Check raw input first for direct JNDI, Text4Shell, or EL/SpEL/OGNL gadgets.
    if has_dollar_brace {
        if let Some((tier, construct, start, end)) = check_jndi(slice) {
            return (
                Some(Finding {
                    tier,
                    construct,
                    context: "log4j",
                    span: start..end,
                }),
                false,
            );
        }
        if let Some((tier, construct, start, end)) = check_text4shell(slice) {
            return (
                Some(Finding {
                    tier,
                    construct,
                    context: "commons_text",
                    span: start..end,
                }),
                false,
            );
        }
    }
    if has_brace
        && profile
            .has_any(ByteClass::Dollar as u32 | ByteClass::Hash as u32 | ByteClass::Percent as u32)
        && let Some((tier, construct, start, end)) = check_el_gadgets(slice)
    {
        return (
            Some(Finding {
                tier,
                construct,
                context: "el",
                span: start..end,
            }),
            false,
        );
    }
    if let Some((tier, construct, start, end)) = check_bare_jvm_gadgets(slice, profile) {
        return (
            Some(Finding {
                tier,
                construct,
                context: "spel",
                span: start..end,
            }),
            false,
        );
    }

    // Run bounded static evaluation for nested Log4j obfuscations only if `${` appears.
    if !has_dollar_brace {
        return (None, false);
    }
    // If the buffer exceeds MAX_RESOLVED_BYTES before reaching `${`, evaluate starting
    // from the first `${` so prepending 16 KiB of padding cannot starve static eval (#158).
    let eval_slice = if slice.len() > MAX_RESOLVED_BYTES
        && let Some(first_expr) = slice.windows(2).position(|w| w == b"${")
    {
        &slice[first_expr..]
    } else {
        slice
    };
    let eval = static_eval_log4j(eval_slice);
    if eval.expansions > 0 {
        if let Some((tier, construct, _, _)) = check_jndi(&eval.resolved) {
            return (
                Some(Finding {
                    tier,
                    construct,
                    context: "log4j_resolved",
                    span: 0..slice.len(),
                }),
                eval.over_budget,
            );
        }
        if let Some((tier, construct, _, _)) = check_text4shell(&eval.resolved) {
            return (
                Some(Finding {
                    tier,
                    construct,
                    context: "log4j_resolved",
                    span: 0..slice.len(),
                }),
                eval.over_budget,
            );
        }
        if let Some((tier, construct, _, _)) = check_el_gadgets(&eval.resolved) {
            return (
                Some(Finding {
                    tier,
                    construct,
                    context: "el_resolved",
                    span: 0..slice.len(),
                }),
                eval.over_budget,
            );
        }
        if eval.obfuscated_ops >= 2
            || (eval.obfuscated_ops >= 1 && find_ci(&eval.resolved, b"jndi").is_some())
        {
            return (
                Some(Finding {
                    tier: Tier::Medium,
                    construct: "lookup.obfuscated",
                    context: "log4j_resolved",
                    span: 0..slice.len(),
                }),
                eval.over_budget,
            );
        }
    }

    if eval.over_budget {
        return (
            (eval.expansions > 0).then_some(Finding {
                tier: Tier::Medium,
                construct: "lookup.over_budget",
                context: "log4j_resolved",
                span: 0..slice.len(),
            }),
            true,
        );
    }

    (None, false)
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
                if best.as_ref().is_none_or(|cur| tf.tier > cur.tier) {
                    best = Some(tf);
                }
            }
        }
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Lookup),
            reason: "scan_bytes_truncated",
            scanned_bytes: head.len() + tail_slice.len(),
            input_bytes: input.len(),
        });
    }
    if over_budget && incomplete.is_none() {
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Lookup),
            reason: "eval_budget",
            scanned_bytes: input.len().min(MAX_SCAN_BYTES),
            input_bytes: input.len(),
        });
    }
    AnalysisOutcome {
        finding: best,
        incomplete,
    }
}
