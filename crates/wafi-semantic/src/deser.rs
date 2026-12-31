//! Structural deserialization, YAML unsafe tag / alias-bomb, and Prototype
//! Pollution semantic analyser (`Language::Deser`).
//!
//! Detects:
//! - Java ObjectInputStream serialization (`\xac\xed\x00\x05` + valid `TC_*` tag,
//!   Base64 `rO0ABX`, or hex `aced00057x`): `High` with known gadget, `Low` without (#164)
//! - Fastjson / Jackson `@type` polymorphic Java class injection and Jackson array form
//! - XStream XML gadgets and `java.beans.XMLDecoder`
//! - PHP `serialize()` object injection (`O:<len>:"<Class>":<n>:{` and
//!   `C:<len>:"<Class>":<n>:{`) with exact byte-length verification `<len> == Class.len()`
//! - Python `pickle` (Base64 protocol 2/3/4/5 and text protocol 0)
//! - .NET Json.NET `$type` gadget chains and `BinaryFormatter` / ViewState (`AAEAAAD/////`)
//! - Ruby `Marshal` (`BAhv...`) and Ruby YAML (`!ruby/object:...`)
//! - Node.js `node-serialize` (`_$$ND_FUNC$$_function`)
//! - YAML dangerous constructor tags (`!!python/object`, `!!javax.script`, etc.)
//!   and YAML anchor/alias Billion Laughs expansion bombs (`&a` / `*a` fanout graph)
//! - JavaScript Prototype Pollution (`"__proto__":{`, `"constructor":{"prototype":`,
//!   `__proto__.` / `__proto__[` / `constructor.prototype`)

use std::collections::HashMap;

use crate::profile::{
    ByteClass, ByteProfile, contains_ci, find, find_byte, find_ci, find_each_ci, head_tail_slices,
};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;
const MAX_YAML_ANCHORS: usize = 64;
const MAX_SER_PROBES: usize = 8;

/// Fast prefilter for deserialization / YAML / Prototype Pollution, and the
/// product payloads of [`crate::cve`].
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    generic_matches(profile) || crate::cve::maybe_matches(profile)
}

/// The grammar-level checks' part of [`maybe_matches`].
fn generic_matches(profile: &ByteProfile) -> bool {
    if profile.len < 8 {
        return false;
    }
    // Java raw magic (`\xac\xed\x00\x05`)
    if profile.has(ByteClass::High) && profile.has(ByteClass::Nul) {
        return true;
    }
    // Base64 / Hex serialization streams (Java, Python pickle, .NET BinaryFormatter, Ruby Marshal)
    if profile.len >= 24
        && profile.has(ByteClass::Upper)
        && (profile.has(ByteClass::Lower) || profile.has(ByteClass::Slash))
    {
        return true;
    }
    if profile.len >= 32
        && profile.has(ByteClass::Digit)
        && profile.has_alpha()
        && !profile.has(ByteClass::Space)
    {
        return true;
    }
    // PHP `serialize()`
    if profile.len >= 10
        && profile.has(ByteClass::Digit)
        && profile.has(ByteClass::Colon)
        && profile.has(ByteClass::Brace)
        && profile.has(ByteClass::DoubleQuote)
    {
        return true;
    }
    // YAML tags (`!!...`, `!<tag:...`, `!ruby/...`)
    if profile.has(ByteClass::Bang) && profile.has_alpha() {
        return true;
    }
    // YAML alias bomb (`&a` + `*a` + `\n` + `:`)
    if profile.has(ByteClass::Amp)
        && profile.has(ByteClass::OpPunct)
        && profile.has(ByteClass::Colon)
        && profile.has(ByteClass::Newline)
    {
        return true;
    }
    // .NET `$type` or `node-serialize` `_$$ND_FUNC$$_`
    if profile.has(ByteClass::Dollar)
        && (profile.has(ByteClass::Colon)
            || profile.has(ByteClass::Paren)
            || profile.has(ByteClass::Upper))
    {
        return true;
    }
    // Fastjson / Jackson `@type`
    if profile.has(ByteClass::OpPunct)
        && profile.has(ByteClass::Colon)
        && profile.has(ByteClass::DoubleQuote)
    {
        return true;
    }
    // Jackson polymorphic array (`["org.springframework...", ...]`)
    if profile.has(ByteClass::Bracket)
        && profile.has(ByteClass::DoubleQuote)
        && profile.has(ByteClass::Dot)
    {
        return true;
    }
    // XStream / XMLDecoder XML deserialization
    if profile.has(ByteClass::Lt) && profile.has(ByteClass::Dot) && profile.has_alpha() {
        return true;
    }
    // Python text pickle protocol 0 (`cos\nsystem\n...`)
    if profile.has(ByteClass::Paren)
        && profile.has_alpha()
        && (profile.has(ByteClass::Newline) || profile.has(ByteClass::Backslash))
    {
        return true;
    }
    // Prototype Pollution (`__proto__` / `constructor.prototype`)
    profile.has(ByteClass::Lower)
        && profile.len >= 10
        && (profile.has(ByteClass::Bracket)
            || profile.has(ByteClass::Brace)
            || (profile.has(ByteClass::Dot) && profile.has(ByteClass::Equals)))
}

pub struct DeserAnalyser;

impl Analyser for DeserAnalyser {
    fn language(&self) -> Language {
        Language::Deser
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

fn is_valid_java_tc_tag(b: u8) -> bool {
    (0x70..=0x7e).contains(&b)
}

/// Single-pass anchored check for known Java deserialization exploit gadget
/// classes and packages inside a decoded binary stream (replacing 35 separate
/// full-buffer scans to eliminate CPU amplification, #157).
pub(crate) fn stream_has_java_gadget(decoded: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 9 <= decoded.len() {
        let b = decoded[i].to_ascii_lowercase();
        let rest = &decoded[i..];
        let matched = match b {
            b'o' => {
                starts_ci(rest, b"org.apache.commons.collections")
                    || starts_ci(rest, b"org/apache/commons/collections")
                    || starts_ci(rest, b"org.apache.commons.beanutils")
                    || starts_ci(rest, b"org.springframework.beans")
                    || starts_ci(rest, b"org.springframework.aop")
                    || starts_ci(rest, b"org.springframework.jndi")
                    || starts_ci(rest, b"org.springframework.context")
                    || starts_ci(rest, b"org.codehaus.groovy.")
                    || starts_ci(rest, b"org.hibernate.")
                    || starts_ci(rest, b"org.mozilla.javascript.")
                    || starts_ci(rest, b"org.jboss.interceptor")
            }
            b'c' => {
                starts_ci(rest, b"com.sun.org.apache.xalan")
                    || starts_ci(rest, b"com/sun/org/apache/xalan")
                    || starts_ci(rest, b"com.sun.rowset.")
                    || starts_ci(rest, b"com.mchange.v2.")
                    || starts_ci(rest, b"com.fasterxml.jackson.databind")
                    || starts_ci(rest, b"com.vaadin.data")
                    || starts_ci(rest, b"chainedtransformer")
                    || starts_ci(rest, b"constanttransformer")
                    || starts_ci(rest, b"clojure.inspector")
                    || starts_ci(rest, b"classpathxmlapplicationcontext")
            }
            b'j' => {
                starts_ci(rest, b"java.lang.runtime")
                    || starts_ci(rest, b"java.lang.processbuilder")
                    || starts_ci(rest, b"javax.management.")
                    || starts_ci(rest, b"javax.naming.")
                    || starts_ci(rest, b"javax.script.")
                    || starts_ci(rest, b"java.beans.eventhandler")
                    || starts_ci(rest, b"java.beans.xmldecoder")
                    || starts_ci(rest, b"java.rmi.server.")
                    || starts_ci(rest, b"java.security.signedobject")
                    || starts_ci(rest, b"java.net.url")
                    || starts_ci(rest, b"jdbcrowsetimpl")
            }
            b't' => starts_ci(rest, b"templatesimpl"),
            b'i' => starts_ci(rest, b"invokertransformer"),
            b'a' => starts_ci(rest, b"annotationinvocationhandler"),
            b'b' => {
                starts_ci(rest, b"badattributevalueexpexception")
                    || starts_ci(rest, b"bsh.xthis")
                    || starts_ci(rest, b"bsh.interpreter")
            }
            b's' => starts_ci(rest, b"scriptenginemanager"),
            _ => false,
        };
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn starts_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn decode_b64_prefix(src: &[u8], max_out: usize) -> Vec<u8> {
    #[inline]
    fn b64v(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity((src.len() * 3 / 4).min(max_out));
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in src {
        if b == b'=' {
            break;
        }
        let Some(v) = b64v(b) else {
            break;
        };
        buf = (buf << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            if out.len() >= max_out {
                break;
            }
        }
    }
    out
}

fn decode_hex_prefix(src: &[u8], max_out: usize) -> Vec<u8> {
    #[inline]
    fn hv(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity((src.len() / 2).min(max_out));
    let mut i = 0;
    while i + 1 < src.len() && out.len() < max_out {
        let (Some(hi), Some(lo)) = (hv(src[i]), hv(src[i + 1])) else {
            break;
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

/// Java serialization stream detection (raw binary, Base64 `rO0ABX`, hex `aced00057x`).
/// Emits `Tier::High` (`deser.java_serialized`) when a known gadget class/package is
/// present, or `Tier::Low` (`deser.java_serialized_unknown`) for unknown Java streams (#164).
/// Strictly bounded to `MAX_SER_PROBES` decoded prefixes to prevent CPU amplification (#157).
fn check_java_serialized(
    slice: &[u8],
    profile: &ByteProfile,
    over_budget: &mut bool,
) -> Option<Finding> {
    let mut fallback_low: Option<Finding> = None;
    let mut probes = 0usize;

    // Raw binary magic: `\xac\xed\x00\x05` followed by valid `TC_*` (`0x70..=0x7E`).
    if profile.has(ByteClass::High) && profile.has(ByteClass::Nul) {
        let mut i = 0usize;
        while i + 4 < slice.len() {
            match find_byte(&slice[i..slice.len() - 4], 0xac) {
                Some(k) => i += k,
                None => break,
            }
            if slice[i] == 0xac
                && slice[i + 1] == 0xed
                && slice[i + 2] == 0x00
                && slice[i + 3] == 0x05
                && is_valid_java_tc_tag(slice[i + 4])
            {
                if probes >= MAX_SER_PROBES {
                    *over_budget = true;
                    break;
                }
                probes += 1;
                let tail = &slice[i..slice.len().min(i + 4096)];
                if stream_has_java_gadget(tail) {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "deser.java_serialized",
                        context: "java_raw",
                        span: i..(i + 5).min(slice.len()),
                    });
                }
                fallback_low.get_or_insert(Finding {
                    tier: Tier::Low,
                    construct: "deser.java_serialized_unknown",
                    context: "java_raw",
                    span: i..(i + 5).min(slice.len()),
                });
                i += 5;
                continue;
            }
            i += 1;
        }
    }

    // Single pass anchored on `b'0'` covers Base64 (`rO0ABX`, exact encoding of
    // `\xac\xed\x00\x05` + `0x70..=0x7f`) and hex (`aced00057[0-9a-f]`).
    if slice.len() >= 24 && profile.has(ByteClass::Digit) && profile.has_alpha() {
        let can_b64 = profile.has(ByteClass::Upper) && profile.has(ByteClass::Lower);
        let mut i = 2usize;
        while i + 3 < slice.len() {
            match find_byte(&slice[i..slice.len() - 3], b'0') {
                Some(k) => i += k,
                None => break,
            }
            if slice[i] == b'0' {
                if can_b64
                    && slice[i - 2] == b'r'
                    && slice[i - 1] == b'O'
                    && slice[i + 1] == b'A'
                    && slice[i + 2] == b'B'
                    && slice[i + 3] == b'X'
                {
                    if probes >= MAX_SER_PROBES {
                        *over_budget = true;
                        break;
                    }
                    let start = i - 2;
                    let head = decode_b64_prefix(&slice[start..slice.len().min(start + 12)], 6);
                    if head.len() >= 5
                        && head[..4] == [0xac, 0xed, 0x00, 0x05]
                        && is_valid_java_tc_tag(head[4])
                    {
                        probes += 1;
                        let decoded = decode_b64_prefix(&slice[start..], 4096);
                        if decoded.len() >= 6 && stream_has_java_gadget(&decoded) {
                            return Some(Finding {
                                tier: Tier::High,
                                construct: "deser.java_serialized",
                                context: "java_b64",
                                span: start..(start + 24).min(slice.len()),
                            });
                        }
                        fallback_low.get_or_insert(Finding {
                            tier: Tier::Low,
                            construct: "deser.java_serialized_unknown",
                            context: "java_b64",
                            span: start..(start + 24).min(slice.len()),
                        });
                        i = (start + 6).max(i + 1);
                        continue;
                    }
                }
                if i >= 4
                    && i + 5 < slice.len()
                    && slice[i + 1] == b'0'
                    && slice[i + 2] == b'0'
                    && slice[i + 3] == b'5'
                    && slice[i + 4] == b'7'
                    && slice[i + 5].is_ascii_hexdigit()
                    && slice[i - 4..i].eq_ignore_ascii_case(b"aced")
                {
                    if probes >= MAX_SER_PROBES {
                        *over_budget = true;
                        break;
                    }
                    let start = i - 4;
                    let head = decode_hex_prefix(&slice[start..slice.len().min(start + 12)], 6);
                    if head.len() >= 5 && is_valid_java_tc_tag(head[4]) {
                        probes += 1;
                        let decoded = decode_hex_prefix(&slice[start..], 4096);
                        if decoded.len() >= 6 && stream_has_java_gadget(&decoded) {
                            return Some(Finding {
                                tier: Tier::High,
                                construct: "deser.java_serialized",
                                context: "java_hex",
                                span: start..(start + 20).min(slice.len()),
                            });
                        }
                        fallback_low.get_or_insert(Finding {
                            tier: Tier::Low,
                            construct: "deser.java_serialized_unknown",
                            context: "java_hex",
                            span: start..(start + 20).min(slice.len()),
                        });
                        i = (start + 10).max(i + 1);
                        continue;
                    }
                }
            }
            i += 1;
        }
    }
    fallback_low
}

/// 2. PHP `serialize()` object injection (`O:<len>:"<Class>":<count>:{` or `C:<len>:"<Class>":<len>:{`).
///
/// Requires exact `<len> == Class.len()` verification so random text cannot collide.
fn check_php_serialized(slice: &[u8]) -> Option<Finding> {
    if slice.len() < 11 {
        return None;
    }
    let mut i = 0usize;
    while i + 10 < slice.len() {
        // Only a `:` at `i + 1` starts a candidate: jump to the next one.
        match find_byte(&slice[i + 1..slice.len() - 9], b':') {
            Some(k) => i += k,
            None => break,
        }
        if matches!(slice[i], b'O' | b'C') && slice[i + 1] == b':' {
            // Optional `+` before length (PHP CVE-2016-7124 bypass `O:+4:"Test":1:{`).
            let mut p = i + 2;
            if slice.get(p) == Some(&b'+') {
                p += 1;
            }
            let len_start = p;
            while p < slice.len() && p - len_start < 4 && slice[p].is_ascii_digit() {
                p += 1;
            }
            if p > len_start
                && slice.get(p) == Some(&b':')
                && slice.get(p + 1) == Some(&b'"')
                && let Ok(len_str) = std::str::from_utf8(&slice[len_start..p])
                && let Ok(class_len) = len_str.parse::<usize>()
                && (1..=128).contains(&class_len)
            {
                let cname_start = p + 2;
                let cname_end = cname_start + class_len;
                if cname_end + 4 <= slice.len()
                    && slice[cname_end] == b'"'
                    && slice[cname_end + 1] == b':'
                {
                    let cname = &slice[cname_start..cname_end];
                    let cname_ok = cname
                        .iter()
                        .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'\\'));
                    if cname_ok {
                        let mut q = cname_end + 2;
                        let cnt_start = q;
                        while q < slice.len() && q - cnt_start < 5 && slice[q].is_ascii_digit() {
                            q += 1;
                        }
                        if q > cnt_start
                            && slice.get(q) == Some(&b':')
                            && slice.get(q + 1) == Some(&b'{')
                        {
                            return Some(Finding {
                                tier: Tier::High,
                                construct: "deser.php_object",
                                context: "php_serialize",
                                span: i..(q + 2),
                            });
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// 3. YAML dangerous constructor tags (`!!python/object`, `!!javax.script`, `!ruby/object:`, etc.).
fn check_yaml_tags(slice: &[u8]) -> Option<Finding> {
    if !slice.contains(&b'!') {
        return None;
    }
    const DANGEROUS_TAGS: [&[u8]; 19] = [
        b"!!python/object",
        b"!!python/module",
        b"!!python/name",
        b"!!javax.script.",
        b"!!java.net.url",
        b"!!java.lang.runtime",
        b"!!java.lang.processbuilder",
        b"!!com.sun.rowset.",
        b"!!org.springframework.",
        b"!!ruby/object:",
        b"!!ruby/hash:",
        b"!ruby/object:",
        b"!ruby/hash:",
        b"!ruby/struct:",
        b"!ruby/marshalable:",
        b"!<tag:yaml.org,2002:python/",
        b"!<tag:yaml.org,2002:javax.",
        b"!<tag:yaml.org,2002:java.",
        b"!<tag:ruby.yaml.org,2002:object:",
    ];
    for (tag, pos) in DANGEROUS_TAGS
        .iter()
        .zip(find_each_ci(slice, &DANGEROUS_TAGS))
    {
        if let Some(pos) = pos {
            return Some(Finding {
                tier: Tier::High,
                construct: "deser.yaml_tag",
                context: "yaml",
                span: pos..(pos + tag.len()).min(slice.len()),
            });
        }
    }
    None
}

/// 4. YAML anchor/alias Billion Laughs expansion bomb (`&a ["lol",...]; b: &b [*a,*a,...]`).
///
/// Uses the same iterative graph-amplification model as XML Billion Laughs.
fn check_yaml_alias_bomb(slice: &[u8]) -> Option<Finding> {
    if !slice.contains(&b'&') || !slice.contains(&b'*') || !slice.contains(&b'\n') {
        return None;
    }
    let mut anchors: HashMap<Vec<u8>, Vec<Vec<u8>>> = HashMap::new();
    let mut current_anchor: Option<Vec<u8>> = None;

    for line in slice.split(|&b| b == b'\n').take(256) {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line).trim_ascii();
        if trimmed.is_empty() || trimmed.starts_with(b"#") {
            continue;
        }
        // Check if this line defines a new mapping key with an anchor (`b: &b [*a, *a]`).
        if let Some(colon) = trimmed.iter().position(|&b| b == b':') {
            let after_colon = &trimmed[colon + 1..];
            if let Some(amp) = after_colon.iter().position(|&b| b == b'&') {
                let name_start = amp + 1;
                let mut name_end = name_start;
                while name_end < after_colon.len()
                    && (after_colon[name_end].is_ascii_alphanumeric()
                        || matches!(after_colon[name_end], b'_' | b'-'))
                {
                    name_end += 1;
                }
                if name_end > name_start && anchors.len() < MAX_YAML_ANCHORS {
                    let name = after_colon[name_start..name_end].to_vec();
                    let refs = extract_yaml_aliases(&after_colon[name_end..]);
                    anchors.entry(name.clone()).or_default().extend(refs);
                    current_anchor = Some(name);
                    continue;
                }
            } else {
                current_anchor = None;
            }
        }
        // Block-sequence continuation line (`  - *a`).
        if let Some(ref anchor) = current_anchor
            && trimmed.starts_with(b"-")
            && let Some(slot) = anchors.get_mut(anchor)
        {
            slot.extend(extract_yaml_aliases(trimmed));
        }
    }

    if anchors.len() < 3 {
        return None;
    }
    let mut weight: HashMap<&[u8], usize> = anchors.keys().map(|k| (k.as_slice(), 1)).collect();
    for _pass in 0..16 {
        let mut changed = false;
        let mut next = weight.clone();
        for (name, refs) in &anchors {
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
            }
            if sum >= 64 {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "deser.yaml_alias_bomb",
                    context: "yaml",
                    span: 0..slice.len(),
                });
            }
        }
        weight = next;
        if !changed {
            break;
        }
    }
    None
}

fn extract_yaml_aliases(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut refs = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && refs.len() < 64 {
        if bytes[i] == b'*'
            && (i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || matches!(bytes[i - 1], b'[' | b',' | b'-' | b':'))
        {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
            {
                end += 1;
            }
            if end > start {
                refs.push(bytes[start..end].to_vec());
                i = end;
                continue;
            }
        }
        i += 1;
    }
    refs
}

/// 5. .NET Json.NET `$type` gadget detection.
fn check_dotnet_type_gadget(slice: &[u8]) -> Option<Finding> {
    if !contains_ci(slice, b"\"$type\"") {
        return None;
    }
    const GADGETS: &[&[u8]] = &[
        b"objectdataprovider",
        b"system.diagnostics.process",
        b"windowsidentity",
        b"losformatter",
        b"activitysurrogateselector",
        b"assemblyinstaller",
        b"textformattingrunproperties",
        b"typeconfuse",
        b"expandedwrapper",
        b"system.management.automation",
    ];
    for g in GADGETS {
        if contains_ci(slice, g) {
            return Some(Finding {
                tier: Tier::High,
                construct: "deser.dotnet_type",
                context: "dotnet_json",
                span: 0..slice.len(),
            });
        }
    }
    None
}

/// 6. Prototype Pollution (`"__proto__":{`, `"constructor":{"prototype":`,
///    `__proto__.polluted=1`, `__proto__[polluted]`, `constructor.prototype.x`).
fn check_prototype_pollution(slice: &[u8]) -> Option<Finding> {
    // Fast single-pass anchor: both `__proto__` and `constructor.prototype` contain `proto`.
    let mut i = 0usize;
    let mut saw_prototype = false;
    while i + 5 <= slice.len() {
        match find(&slice[i..], b"proto") {
            Some(k) => i += k,
            None => break,
        }
        if slice[i] == b'p' && &slice[i + 1..i + 5] == b"roto" {
            // A. `__proto__` at `i - 2..i + 7`.
            if i >= 2
                && i + 7 <= slice.len()
                && &slice[i - 2..i] == b"__"
                && &slice[i + 5..i + 7] == b"__"
            {
                let pos = i - 2;
                let after = &slice[pos + 9..];
                let trimmed_after = after.trim_ascii_start();
                let json_key = pos > 0
                    && matches!(slice[pos - 1], b'"' | b'\'')
                    && after.first() == Some(&slice[pos - 1])
                    && after[1..].trim_ascii_start().starts_with(b":");
                let path_syntax = trimmed_after.starts_with(b".")
                    || trimmed_after.starts_with(b"[")
                    || (pos > 0 && slice[pos - 1] == b'[' && after.starts_with(b"]"));
                if json_key || path_syntax {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "deser.prototype_pollution",
                        context: if json_key { "json" } else { "path" },
                        span: pos..(pos + 9).min(slice.len()),
                    });
                }
            }
            if i + 9 <= slice.len() && &slice[i + 5..i + 9] == b"type" {
                saw_prototype = true;
            }
            i += 5;
            continue;
        }
        i += 1;
    }

    if !saw_prototype {
        return None;
    }

    // B. `constructor` + `prototype` pollution in JSON (`"constructor":{"prototype":{...}}`)
    //    or bracket/dot path (`constructor[prototype][x]` / `constructor.prototype.x=`).
    if let Some(cpos) = find(slice, b"constructor") {
        let rest = &slice[cpos + 11..slice.len().min(cpos + 96)];
        let json_chain = cpos > 0
            && slice[cpos - 1] == b'"'
            && rest.starts_with(b"\"")
            && rest[1..].trim_ascii_start().starts_with(b":")
            && contains_ci(rest, b"\"prototype\"");
        let bracket_chain = rest.starts_with(b"[prototype]")
            || rest.starts_with(b"[\"prototype\"]")
            || rest.starts_with(b"['prototype']")
            || (rest.starts_with(b".prototype")
                && rest
                    .get(10)
                    .is_some_and(|&b| matches!(b, b'.' | b'[' | b'=')));
        if json_chain || bracket_chain {
            return Some(Finding {
                tier: Tier::High,
                construct: "deser.prototype_pollution",
                context: if json_chain { "json" } else { "path" },
                span: cpos..(cpos + 11).min(slice.len()),
            });
        }
    }
    None
}

/// 7. Fastjson / Jackson polymorphic JSON (`{"@type":"com.sun.rowset.JdbcRowSetImpl",...}`
///    and Jackson array form `["org.springframework.context.support.ClassPathXmlApplicationContext", ...]`).
///    Excludes benign JSON-LD (`{"@context":"https://schema.org","@type":"Person"}`).
fn check_fastjson_jackson(slice: &[u8], profile: &ByteProfile) -> Option<Finding> {
    // A. `"@type" : "<java.package.ClassName>"`
    if profile.has(ByteClass::OpPunct)
        && profile.has(ByteClass::Colon)
        && profile.has(ByteClass::DoubleQuote)
        && let Some(pos) = find(slice, b"\"@type\"")
    {
        let rest = slice[pos + 7..].trim_ascii_start();
        if let Some(after_colon) = rest.strip_prefix(b":") {
            let val = after_colon.trim_ascii_start();
            if let Some(inner) = val.strip_prefix(b"\"")
                && let Some(qend) = inner.iter().position(|&b| b == b'"')
            {
                let cls = &inner[..qend];
                let is_java_class = cls.contains(&b'.')
                    && !contains_ci(cls, b"schema.org")
                    && !starts_ci(cls, b"http://")
                    && !starts_ci(cls, b"https://")
                    && (starts_ci(cls, b"java.")
                        || starts_ci(cls, b"javax.")
                        || starts_ci(cls, b"com.sun.")
                        || starts_ci(cls, b"org.springframework.")
                        || starts_ci(cls, b"org.apache.")
                        || starts_ci(cls, b"org.codehaus.")
                        || starts_ci(cls, b"org.hibernate.")
                        || starts_ci(cls, b"com.mchange.")
                        || starts_ci(cls, b"com.fasterxml.")
                        || starts_ci(cls, b"ch.qos.")
                        || starts_ci(cls, b"net.sf.")
                        || starts_ci(cls, b"bsh.")
                        || starts_ci(cls, b"ognl.")
                        || starts_ci(cls, b"[l")
                        || stream_has_java_gadget(cls));
                if is_java_class {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "deser.fastjson_jackson",
                        context: "json_type",
                        span: pos..(pos + 7 + qend + 4).min(slice.len()),
                    });
                }
            }
        }
    }

    // B. Jackson polymorphic array `["<java.gadget.Class>", ...]`
    if profile.has(ByteClass::Bracket)
        && profile.has(ByteClass::DoubleQuote)
        && profile.has(ByteClass::Dot)
    {
        let mut from = 0usize;
        while let Some(k) = find_byte(&slice[from..], b'[') {
            let i = from + k;
            from = i + 1;
            let after = slice[i + 1..].trim_ascii_start();
            if let Some(inner) = after.strip_prefix(b"\"")
                && let Some(qend) = inner.iter().position(|&c| c == b'"')
            {
                let cls = &inner[..qend];
                if cls.len() >= 12 && cls.contains(&b'.') && stream_has_java_gadget(cls) {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "deser.fastjson_jackson",
                        context: "jackson_array",
                        span: i..(i + qend + 3).min(slice.len()),
                    });
                }
            }
        }
    }
    None
}

/// 8. XStream XML deserialization and `java.beans.XMLDecoder`.
fn check_xml_deser(slice: &[u8]) -> Option<Finding> {
    if let Some(pos) = find_ci(slice, b"java.beans.xmldecoder") {
        return Some(Finding {
            tier: Tier::High,
            construct: "deser.java_xmldecoder",
            context: "xmldecoder",
            span: pos..(pos + 21).min(slice.len()),
        });
    }
    let has_xstream_marker = contains_ci(slice, b"serialization='custom'")
        || contains_ci(slice, b"serialization=\"custom\"")
        || contains_ci(slice, b"<unserializable-parents")
        || (contains_ci(slice, b"<dynamic-proxy>")
            && (contains_ci(slice, b"eventhandler")
                || contains_ci(slice, b"processbuilder")
                || contains_ci(slice, b"<handler")));
    if has_xstream_marker {
        return Some(Finding {
            tier: Tier::High,
            construct: "deser.xstream",
            context: "xstream",
            span: 0..slice.len().min(128),
        });
    }
    None
}

/// 9. Python `pickle` (Base64 protocol 2/3/4/5 and text protocol 0).
fn check_python_pickle(
    slice: &[u8],
    profile: &ByteProfile,
    over_budget: &mut bool,
) -> Option<Finding> {
    fn has_pickle_gadget(bytes: &[u8]) -> bool {
        (contains_ci(bytes, b"posix")
            || contains_ci(bytes, b"subprocess")
            || contains_ci(bytes, b"builtins")
            || contains_ci(bytes, b"__builtin__")
            || find(bytes, b"os\ns").is_some()
            || find(bytes, b"nt\ns").is_some())
            && (contains_ci(bytes, b"system")
                || contains_ci(bytes, b"popen")
                || contains_ci(bytes, b"eval")
                || contains_ci(bytes, b"exec")
                || contains_ci(bytes, b"getattr")
                || contains_ci(bytes, b"check_output"))
    }

    // A. Base64 pickle headers: `gASV` (proto 4 `\x80\x04\x95`), `gANj` (proto 3 `\x80\x03c`),
    //    `gAJj` (proto 2 `\x80\x02c`).
    if slice.len() >= 24 && profile.has(ByteClass::Upper) && profile.has(ByteClass::Lower) {
        let mut probes = 0usize;
        let mut i = 0usize;
        while i + 4 <= slice.len() {
            match find(&slice[i..], b"gA") {
                Some(k) if i + k + 4 <= slice.len() => i += k,
                _ => break,
            }
            if slice[i] == b'g'
                && slice[i + 1] == b'A'
                && ((slice[i + 2] == b'S' && slice[i + 3] == b'V')
                    || (slice[i + 2] == b'N' && slice[i + 3] == b'j')
                    || (slice[i + 2] == b'J' && slice[i + 3] == b'j'))
            {
                if probes >= MAX_SER_PROBES {
                    *over_budget = true;
                    break;
                }
                probes += 1;
                let decoded = decode_b64_prefix(&slice[i..], 4096);
                if decoded.len() >= 8 && decoded[0] == 0x80 && has_pickle_gadget(&decoded) {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "deser.python_pickle",
                        context: "pickle_b64",
                        span: i..(i + 24).min(slice.len()),
                    });
                }
                i += 4;
                continue;
            }
            i += 1;
        }
    }

    // B. Text protocol 0 (`cos\nsystem\n(S'id'\ntR.`, supporting real or escaped `\n`).
    if profile.has(ByteClass::Paren)
        && (profile.has(ByteClass::Newline) || profile.has(ByteClass::Backslash))
    {
        const PROTO0: [&[u8]; 10] = [
            b"cos\nsystem".as_slice(),
            b"cos\\nsystem",
            b"cposix\nsystem",
            b"cposix\\nsystem",
            b"csubprocess\npopen",
            b"csubprocess\\npopen",
            b"cbuiltins\neval",
            b"cbuiltins\\neval",
            b"c__builtin__\neval",
            b"c__builtin__\\neval",
        ];
        for (pat, pos) in PROTO0.iter().zip(find_each_ci(slice, &PROTO0)) {
            if let Some(pos) = pos
                && (slice[pos..].contains(&b'(')
                    && (contains_ci(&slice[pos..], b"tr") || slice[pos..].contains(&b'R')))
            {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "deser.python_pickle",
                    context: "pickle_proto0",
                    span: pos..(pos + pat.len()).min(slice.len()),
                });
            }
        }
    }
    None
}

/// 10. .NET `BinaryFormatter` / ViewState (`AAEAAAD/////`) and Ruby `Marshal` (`BAhv`).
fn check_dotnet_and_ruby_b64(
    slice: &[u8],
    profile: &ByteProfile,
    over_budget: &mut bool,
) -> Option<Finding> {
    if slice.len() < 24 || !profile.has(ByteClass::Upper) {
        return None;
    }
    let mut probes = 0usize;

    // .NET BinaryFormatter SerializedStreamHeader: Base64 `AAEAAAD/////` (`\x00\x01\x00\x00\x00\xff\xff\xff\xff`).
    if profile.has(ByteClass::Slash)
        && let Some(i) = find(slice, b"AAEAAAD/////")
    {
        let decoded = decode_b64_prefix(&slice[i..], 4096);
        let has_gadget = contains_ci(&decoded, b"objectdataprovider")
            || contains_ci(&decoded, b"diagnostics.process")
            || contains_ci(&decoded, b"typeconfusedelegate")
            || contains_ci(&decoded, b"activitysurrogateselector")
            || contains_ci(&decoded, b"windowsidentity")
            || contains_ci(&decoded, b"losformatter")
            || contains_ci(&decoded, b"dataset")
            || contains_ci(&decoded, b"sessionsecuritytoken")
            || contains_ci(&decoded, b"textformattingrunproperties");
        let tier = if has_gadget
            || contains_ci(&decoded, b"system,")
            || contains_ci(&decoded, b"mscorlib")
        {
            Tier::High
        } else {
            Tier::Medium
        };
        return Some(Finding {
            tier,
            construct: "deser.dotnet_binaryformatter",
            context: "dotnet_b64",
            span: i..(i + 24).min(slice.len()),
        });
    }

    // Ruby Marshal 4.8 Object (`\x04\x08o:` -> Base64 `BAhv`).
    if profile.has(ByteClass::Lower) {
        let mut i = 0usize;
        while i + 4 <= slice.len() {
            match find(&slice[i..], b"BAhv") {
                Some(k) => i += k,
                None => break,
            }
            if &slice[i..i + 4] == b"BAhv" {
                if probes >= MAX_SER_PROBES {
                    *over_budget = true;
                    break;
                }
                probes += 1;
                let decoded = decode_b64_prefix(&slice[i..], 4096);
                if decoded.len() >= 8
                    && &decoded[..4] == b"\x04\x08o:"
                    && (contains_ci(&decoded, b"gem::")
                        || contains_ci(&decoded, b"activesupport::")
                        || contains_ci(&decoded, b"deprecation")
                        || contains_ci(&decoded, b"erb")
                        || contains_ci(&decoded, b"writeadapter")
                        || contains_ci(&decoded, b"rack::")
                        || contains_ci(&decoded, b"openstruct")
                        || contains_ci(&decoded, b"drb::"))
                {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "deser.ruby_marshal",
                        context: "ruby_b64",
                        span: i..(i + 24).min(slice.len()),
                    });
                }
                i += 4;
                continue;
            }
            i += 1;
        }
    }
    None
}

/// 11. Node.js `node-serialize` (`_$$ND_FUNC$$_function`).
fn check_node_serialize(slice: &[u8]) -> Option<Finding> {
    if let Some(pos) = find(slice, b"_$$ND_FUNC$$_") {
        return Some(Finding {
            tier: Tier::High,
            construct: "deser.node_serialize",
            context: "node_serialize",
            span: pos..(pos + 13).min(slice.len()),
        });
    }
    None
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

fn detect_window(slice: &[u8], profile: &ByteProfile) -> (Option<Finding>, bool) {
    if crate::cve::maybe_matches(profile)
        && let Some(f) = crate::cve::detect(slice, profile)
    {
        return (Some(f), false);
    }
    if !generic_matches(profile) {
        return (None, false);
    }
    let mut best: Option<Finding> = None;
    let mut over_budget = false;

    if ((profile.has(ByteClass::High) && profile.has(ByteClass::Nul))
        || (profile.len >= 24 && profile.has(ByteClass::Digit) && profile.has_alpha()))
        && let Some(f) = check_java_serialized(slice, profile, &mut over_budget)
    {
        let is_high = f.tier == Tier::High;
        update_best(&mut best, f);
        if is_high {
            return (best, over_budget);
        }
    }
    if profile.has(ByteClass::Colon)
        && profile.has(ByteClass::Brace)
        && profile.has(ByteClass::DoubleQuote)
        && profile.has(ByteClass::Digit)
        && let Some(f) = check_php_serialized(slice)
    {
        return (Some(f), over_budget);
    }
    if profile.has(ByteClass::Bang)
        && let Some(f) = check_yaml_tags(slice)
    {
        return (Some(f), over_budget);
    }
    if profile.has(ByteClass::Amp)
        && profile.has(ByteClass::OpPunct)
        && profile.has(ByteClass::Newline)
        && let Some(f) = check_yaml_alias_bomb(slice)
    {
        return (Some(f), over_budget);
    }
    if profile.has(ByteClass::Dollar) {
        if profile.has(ByteClass::Colon)
            && let Some(f) = check_dotnet_type_gadget(slice)
        {
            return (Some(f), over_budget);
        }
        if profile.has(ByteClass::Upper)
            && let Some(f) = check_node_serialize(slice)
        {
            return (Some(f), over_budget);
        }
    }
    if (profile.has(ByteClass::OpPunct) || profile.has(ByteClass::Bracket))
        && profile.has(ByteClass::DoubleQuote)
        && let Some(f) = check_fastjson_jackson(slice, profile)
    {
        return (Some(f), over_budget);
    }
    if profile.has(ByteClass::Lt)
        && profile.has(ByteClass::Dot)
        && let Some(f) = check_xml_deser(slice)
    {
        return (Some(f), over_budget);
    }
    if let Some(f) = check_python_pickle(slice, profile, &mut over_budget) {
        return (Some(f), over_budget);
    }
    if let Some(f) = check_dotnet_and_ruby_b64(slice, profile, &mut over_budget) {
        let is_high = f.tier == Tier::High;
        update_best(&mut best, f);
        if is_high {
            return (best, over_budget);
        }
    }
    if profile.has(ByteClass::Lower)
        && slice.len() >= 10
        && (slice.contains(&b'_') || (slice.len() >= 21 && slice.contains(&b'p')))
        && let Some(f) = check_prototype_pollution(slice)
    {
        return (Some(f), over_budget);
    }
    (best, over_budget)
}

/// Detect deserialization, YAML unsafe tag/alias-bomb, or Prototype Pollution.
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
            language: Some(Language::Deser),
            reason: "scan_bytes_truncated",
            scanned_bytes: head.len() + tail_slice.len(),
            input_bytes: input.len(),
        });
    }
    if over_budget && incomplete.is_none() {
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Deser),
            reason: "probe_budget",
            scanned_bytes: input.len().min(MAX_SCAN_BYTES),
            input_bytes: input.len(),
        });
    }
    AnalysisOutcome {
        finding: best,
        incomplete,
    }
}
