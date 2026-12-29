//! Structural deserialization, YAML unsafe tag / alias-bomb, and Prototype
//! Pollution semantic analyser (dispatched under `Language::NoSql`).
//!
//! Detects:
//! - Java ObjectInputStream serialization (`\xac\xed\x00\x05` + valid `TC_*` tag,
//!   Base64 `rO0ABX`/`rO0ABQ`, or hex `aced00057x`)
//! - PHP `serialize()` object injection (`O:<len>:"<Class>":<n>:{` and
//!   `C:<len>:"<Class>":<n>:{`) with exact byte-length verification `<len> == Class.len()`
//! - YAML dangerous constructor tags (`!!python/object`, `!!javax.script`,
//!   `!!java.net.URL`, `!!ruby/object`, etc.) and YAML anchor/alias Billion Laughs
//!   expansion bombs (`&a` / `*a` fanout graph)
//! - .NET Json.NET `$type` gadget chains (`System.Windows.Data.ObjectDataProvider`,
//!   `System.Diagnostics.Process`, etc.)
//! - JavaScript Prototype Pollution (`"__proto__":{`, `"constructor":{"prototype":`,
//!   `__proto__.` / `__proto__[` / `constructor.prototype`)

use std::collections::HashMap;

use crate::profile::{ByteClass, ByteProfile};
use crate::{Finding, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;
const MAX_YAML_ANCHORS: usize = 64;

/// Fast prefilter for deserialization / YAML / Prototype Pollution.
pub(crate) fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 8 {
        return false;
    }
    // Java raw magic (`\xac\xed\x00\x05`)
    if profile.has(ByteClass::High) && profile.has(ByteClass::Nul) {
        return true;
    }
    // Java Base64 (`rO0AB...`, >=32 chars with gadget) or hex (`aced0005...`, >=32 chars, no space)
    if profile.has(ByteClass::Digit) && profile.has_alpha() {
        if profile.len >= 32
            && profile.has(ByteClass::Upper)
            && profile.has(ByteClass::Lower)
            && !profile.has(ByteClass::Space)
        {
            return true;
        }
        if profile.len >= 32
            && !profile.has(ByteClass::Space)
            && !profile.has(ByteClass::Slash)
            && !profile.has(ByteClass::Dot)
        {
            return true;
        }
        if profile.len >= 10
            && profile.has(ByteClass::Colon)
            && profile.has(ByteClass::Brace)
            && profile.has(ByteClass::DoubleQuote)
        {
            return true;
        }
    }
    // YAML tags (`!!...` / `!<tag:...`)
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
    // .NET `$type`
    if profile.has(ByteClass::Dollar) && profile.has(ByteClass::Colon) {
        return true;
    }
    // Prototype Pollution (`__proto__` / `constructor.prototype`)
    profile.has(ByteClass::Lower)
        && profile.len >= 10
        && (profile.has(ByteClass::Bracket)
            || profile.has(ByteClass::Brace)
            || (profile.has(ByteClass::Dot) && profile.has(ByteClass::Equals)))
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn is_valid_java_tc_tag(b: u8) -> bool {
    (0x70..=0x7e).contains(&b)
}

/// Known Java deserialization exploit gadget classes and packages (ysoserial,
/// CommonsCollections, BeanUtils, Spring, Xalan/TemplatesImpl, Groovy, JNDI/RMI,
/// Hibernate, Jackson, BeanShell, C3P0, Rhino, JBoss, URLDNS, etc.).
///
/// Legitimate production Java sites (e.g. eDreams/Opodo `FeatureContext`, JSF ViewState)
/// frequently serialize benign application DTOs in cookies; verifying the decoded stream
/// carries a dangerous gadget class eliminates those FPs while keeping full exploit recall.
const JAVA_GADGET_MARKERS: &[&[u8]] = &[
    b"org.apache.commons.collections",
    b"org/apache/commons/collections",
    b"org.apache.commons.beanutils",
    b"org.springframework.beans",
    b"org.springframework.aop",
    b"org.springframework.jndi",
    b"com.sun.org.apache.xalan",
    b"com/sun/org/apache/xalan",
    b"TemplatesImpl",
    b"InvokerTransformer",
    b"ChainedTransformer",
    b"ConstantTransformer",
    b"AnnotationInvocationHandler",
    b"BadAttributeValueExpException",
    b"JdbcRowSetImpl",
    b"ScriptEngineManager",
    b"java.lang.Runtime",
    b"java.lang.ProcessBuilder",
    b"javax.management.",
    b"javax.naming.",
    b"javax.script.",
    b"java.beans.EventHandler",
    b"java.rmi.server.",
    b"java.security.SignedObject",
    b"java.net.URL",
    b"org.codehaus.groovy.",
    b"org.hibernate.",
    b"org.mozilla.javascript.",
    b"com.mchange.v2.",
    b"bsh.XThis",
    b"bsh.Interpreter",
    b"com.fasterxml.jackson.databind",
    b"org.jboss.interceptor",
    b"clojure.inspector",
    b"com.vaadin.data",
];

fn stream_has_java_gadget(decoded: &[u8]) -> bool {
    JAVA_GADGET_MARKERS.iter().any(|m| contains_ci(decoded, m))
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

/// Java serialization stream detection (raw binary, Base64, hex) verified
/// to reference a known dangerous gadget class or package.
fn check_java_serialized(slice: &[u8], profile: &ByteProfile) -> Option<Finding> {
    // Raw binary magic: `\xac\xed\x00\x05` followed by valid `TC_*` (`0x70..=0x7E`).
    if profile.has(ByteClass::High) && profile.has(ByteClass::Nul) {
        for i in 0..slice.len().saturating_sub(4) {
            if slice[i] == 0xac
                && slice[i + 1] == 0xed
                && slice[i + 2] == 0x00
                && slice[i + 3] == 0x05
                && is_valid_java_tc_tag(slice[i + 4])
            {
                let tail = &slice[i..slice.len().min(i + 4096)];
                if stream_has_java_gadget(tail) {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "deser.java_serialized",
                        context: "java_raw",
                        span: i..(i + 5).min(slice.len()),
                    });
                }
            }
        }
    }

    // Single pass anchored on `b'0'` covers both Base64 (`rO0AB[XQ36]`) and hex (`aced00057[0-9a-f]`).
    if slice.len() >= 32 && profile.has(ByteClass::Digit) && profile.has_alpha() {
        let can_b64 = profile.has(ByteClass::Upper) && profile.has(ByteClass::Lower);
        let mut i = 2usize;
        while i + 3 < slice.len() {
            if slice[i] == b'0' {
                if can_b64
                    && slice[i - 2] == b'r'
                    && slice[i - 1] == b'O'
                    && slice[i + 1] == b'A'
                    && slice[i + 2] == b'B'
                    && matches!(slice[i + 3], b'X' | b'Q' | b'3' | b'6')
                {
                    let start = i - 2;
                    let decoded = decode_b64_prefix(&slice[start..], 4096);
                    if decoded.len() >= 6 && stream_has_java_gadget(&decoded) {
                        return Some(Finding {
                            tier: Tier::High,
                            construct: "deser.java_serialized",
                            context: "java_b64",
                            span: start..(start + 24).min(slice.len()),
                        });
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
                    let start = i - 4;
                    let decoded = decode_hex_prefix(&slice[start..], 4096);
                    if decoded.len() >= 6 && stream_has_java_gadget(&decoded) {
                        return Some(Finding {
                            tier: Tier::High,
                            construct: "deser.java_serialized",
                            context: "java_hex",
                            span: start..(start + 20).min(slice.len()),
                        });
                    }
                }
            }
            i += 1;
        }
    }
    None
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

/// 3. YAML dangerous constructor tags (`!!python/object`, `!!javax.script`, etc.).
fn check_yaml_tags(slice: &[u8]) -> Option<Finding> {
    if !slice.windows(2).any(|w| w == b"!!" || w == b"!<") {
        return None;
    }
    const DANGEROUS_TAGS: &[&[u8]] = &[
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
        b"!<tag:yaml.org,2002:python/",
        b"!<tag:yaml.org,2002:javax.",
        b"!<tag:yaml.org,2002:java.",
    ];
    for tag in DANGEROUS_TAGS {
        if let Some(pos) = slice
            .windows(tag.len())
            .position(|w| w.eq_ignore_ascii_case(tag))
        {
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
    if let Some(cpos) = slice.windows(11).position(|w| w == b"constructor") {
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

/// Detect deserialization, YAML unsafe tag/alias-bomb, or Prototype Pollution.
pub(crate) fn detect(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if !maybe_matches(profile) {
        return None;
    }
    let slice = &input[..input.len().min(MAX_SCAN_BYTES)];

    if ((profile.has(ByteClass::High) && profile.has(ByteClass::Nul))
        || (profile.len >= 32 && profile.has(ByteClass::Digit) && profile.has_alpha()))
        && let Some(f) = check_java_serialized(slice, profile)
    {
        return Some(f);
    }
    if profile.has(ByteClass::Colon)
        && profile.has(ByteClass::Brace)
        && profile.has(ByteClass::DoubleQuote)
        && profile.has(ByteClass::Digit)
        && let Some(f) = check_php_serialized(slice)
    {
        return Some(f);
    }
    if profile.has(ByteClass::Bang)
        && let Some(f) = check_yaml_tags(slice)
    {
        return Some(f);
    }
    if profile.has(ByteClass::Amp)
        && profile.has(ByteClass::OpPunct)
        && profile.has(ByteClass::Newline)
        && let Some(f) = check_yaml_alias_bomb(slice)
    {
        return Some(f);
    }
    if profile.has(ByteClass::Dollar)
        && profile.has(ByteClass::Colon)
        && let Some(f) = check_dotnet_type_gadget(slice)
    {
        return Some(f);
    }
    if profile.has(ByteClass::Lower)
        && slice.len() >= 10
        && (slice.contains(&b'_') || (slice.len() >= 21 && slice.contains(&b'p')))
        && let Some(f) = check_prototype_pollution(slice)
    {
        return Some(f);
    }
    None
}
