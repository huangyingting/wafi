//! RFC 4515 / RFC 4526 LDAP filter injection parser (`Language::Ldap`).
//!
//! Parses real LDAP search-filter syntax both standalone and after a host
//! filter breakout (`)(`, `*)`, `))`):
//! - Boolean compound filters: `(|(attr=val)...)`, `(&(attr=val)...)`, `(!(attr=val))`
//! - RFC 4526 absolute true/false breakouts: `admin)(&)`, `*)(&`, `)(|)`
//! - Attribute assertion items: `(attr=val)`, `(attr~=val)`, `(attr>=val)`, `(attr<=val)`,
//!   `(attr:=val)` (extensible match)
//! - RFC 4515 hex escapes (`\2a`, `\28`, `\29`, `\00`) and NUL-byte truncation (`*))\0`, `)(cn=))\0`)
//!
//! Distinguishes injection breakouts / wildcard/OR bypasses (`Tier::High`, `ldap.filter_injection`)
//! from standalone balanced directory filters (`(&(objectClass=user)(cn=John))`, `Tier::Medium`,
//! `ldap.filter_standalone`).

use crate::profile::{ByteClass, ByteProfile, has_local_telemetry_noise, scan_with_head_tail};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

const MAX_SCAN_BYTES: usize = 16 * 1024;
const MAX_DEPTH: usize = 16;
const MAX_ITEMS: usize = 64;

/// Fast prefilter: LDAP filter injection always needs `(` or `)` paired with
/// `&`, `|`, `!`, `*`, `=`, or NUL truncation.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 4 || !profile.has(ByteClass::Paren) {
        return false;
    }
    if profile.has(ByteClass::Equals)
        && profile.has_alpha()
        && profile.has_any(
            ByteClass::Pipe as u32
                | ByteClass::Amp as u32
                | ByteClass::Bang as u32
                | ByteClass::OpPunct as u32
                | ByteClass::Nul as u32
                | ByteClass::Percent as u32
                | ByteClass::Backslash as u32,
        )
    {
        return true;
    }
    // Breakout without `=` (`*)(&`, `admin)(&)`, `*))%00`, `*()|&'`).
    profile.has_any(
        ByteClass::Amp as u32
            | ByteClass::Pipe as u32
            | ByteClass::Bang as u32
            | ByteClass::Nul as u32
            | ByteClass::Percent as u32,
    ) && profile.has_any(
        ByteClass::OpPunct as u32
            | ByteClass::Lower as u32
            | ByteClass::Upper as u32
            | ByteClass::SingleQuote as u32
            | ByteClass::DoubleQuote as u32,
    )
}

pub struct LdapAnalyser;

impl Analyser for LdapAnalyser {
    fn language(&self) -> Language {
        Language::Ldap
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

fn is_known_ldap_attr(attr: &[u8]) -> bool {
    const ATTRS: &[&[u8]] = &[
        b"uid",
        b"cn",
        b"sn",
        b"ou",
        b"dc",
        b"dn",
        b"o",
        b"c",
        b"mail",
        b"email",
        b"objectclass",
        b"userpassword",
        b"password",
        b"pass",
        b"pwd",
        b"samaccountname",
        b"userprincipalname",
        b"distinguishedname",
        b"member",
        b"memberof",
        b"givenname",
        b"displayname",
        b"description",
        b"telephonenumber",
        b"employeenumber",
        b"entrydn",
        b"userid",
        b"username",
        b"user",
        b"login",
        b"account",
        b"role",
        b"group",
        b"admin",
    ];
    ATTRS.iter().any(|a| attr.eq_ignore_ascii_case(a))
}

#[derive(Default)]
struct ParseStats {
    bool_ops: usize,
    or_ops: usize,
    absolute_ops: usize,
    items: usize,
    empty_val_items: usize,
    wildcard_items: usize,
    known_attr_items: usize,
    hex_escapes: usize,
    closed_filters: usize,
    unclosed_filters: usize,
}

fn is_attr_start(b: u8) -> bool {
    b.is_ascii_alphabetic()
}

fn is_attr_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b';' | b'.')
}

/// Parse an RFC 4515 / RFC 4526 filter `(...)` starting at `src[pos] == b'('`.
/// Allows the final injected filter to omit its trailing `)` when closing
/// a host filter (e.g. `admin)(|(uid=*`).
fn parse_filter(src: &[u8], pos: &mut usize, depth: usize, stats: &mut ParseStats) -> bool {
    if depth >= MAX_DEPTH || stats.items >= MAX_ITEMS || src.get(*pos) != Some(&b'(') {
        return false;
    }
    let save = *pos;
    *pos += 1;
    let Some(&op) = src.get(*pos) else {
        *pos = save;
        return false;
    };

    // 1. Boolean compound filter: `(&(...))`, `(|(...))`, `(!(...))`, or RFC 4526
    //    absolute true/false filter `(&)` / `(|)` (and unclosed breakout `(&` / `(|`).
    if matches!(op, b'&' | b'|' | b'!') {
        if op == b'|' {
            stats.or_ops += 1;
        }
        let next = src.get(*pos + 1).copied();
        if matches!(op, b'&' | b'|') && matches!(next, Some(b')') | None) {
            *pos += 1;
            if next == Some(b')') {
                *pos += 1;
                stats.closed_filters += 1;
            } else {
                stats.unclosed_filters += 1;
            }
            stats.bool_ops += 1;
            stats.absolute_ops += 1;
            return true;
        }
        if next == Some(b'(') {
            *pos += 1;
            let mut children = 0usize;
            while *pos < src.len() && src[*pos] == b'(' && stats.items < MAX_ITEMS {
                if !parse_filter(src, pos, depth + 1, stats) {
                    break;
                }
                children += 1;
                if op == b'!' {
                    break;
                }
            }
            if children == 0 {
                *pos = save;
                return false;
            }
            stats.bool_ops += 1;
            if src.get(*pos) == Some(&b')') {
                *pos += 1;
                stats.closed_filters += 1;
            } else {
                stats.unclosed_filters += 1;
            }
            return true;
        }
        // Permissive PayloadsAllTheThings variant: `((|userpassword=*)` where `|`/`&`
        // directly precedes `attr=val` inside a parenthesized filter.
        if next.is_some_and(is_attr_start) {
            *pos += 1;
            if parse_attr_assertion(src, pos, stats) {
                stats.bool_ops += 1;
                return true;
            }
        }
        *pos = save;
        return false;
    }

    // 2. Simple / substring / extensible item: `(attr=val)`, `(attr~=val)`, `(attr>=val)`, `(attr<=val)`.
    if !parse_attr_assertion(src, pos, stats) {
        *pos = save;
        return false;
    }
    true
}

fn parse_attr_assertion(src: &[u8], pos: &mut usize, stats: &mut ParseStats) -> bool {
    let save = *pos;
    let Some(&first) = src.get(*pos) else {
        return false;
    };
    let attr_start = *pos;
    if is_attr_start(first) {
        *pos += 1;
        while *pos < src.len() && *pos - attr_start < 40 && is_attr_char(src[*pos]) {
            *pos += 1;
        }
    } else if first.is_ascii_digit() {
        // Numeric OID attribute (`1.2.840.113556...`).
        let mut dots = 0usize;
        while *pos < src.len() && *pos - attr_start < 40 {
            let c = src[*pos];
            if c.is_ascii_digit() {
                *pos += 1;
            } else if c == b'.' {
                dots += 1;
                *pos += 1;
            } else {
                break;
            }
        }
        if dots < 2 {
            *pos = save;
            return false;
        }
    } else {
        return false;
    }
    let attr = &src[attr_start..*pos];
    if attr.is_empty() || attr.ends_with(b";") {
        *pos = save;
        return false;
    }

    // Filter operator: `=`, `~=`, `>=`, `<=`, `:=`.
    match src.get(*pos) {
        Some(b'=') => *pos += 1,
        Some(b'~' | b'>' | b'<' | b':') if src.get(*pos + 1) == Some(&b'=') => *pos += 2,
        _ => {
            *pos = save;
            return false;
        }
    }

    // Assertion value: bytes up to `)` or NUL/EOF. Empty value (`)(cn=))\x00`) is
    // allowed only when followed by `)` and checked against NUL/known-attr context.
    let val_start = *pos;
    let mut has_wildcard = false;
    let mut has_hex = false;
    while *pos < src.len() {
        let c = src[*pos];
        if c == b')' || c == 0 {
            break;
        }
        if matches!(c, b'(' | b'\r' | b'\n' | b'<' | b'>') {
            *pos = save;
            return false;
        }
        if c == b'\\'
            && *pos + 2 < src.len()
            && src[*pos + 1].is_ascii_hexdigit()
            && src[*pos + 2].is_ascii_hexdigit()
        {
            has_hex = true;
            *pos += 3;
            continue;
        }
        if c == b'*' {
            has_wildcard = true;
        }
        *pos += 1;
    }
    let val = &src[val_start..*pos];
    if val.len() > 128 {
        *pos = save;
        return false;
    }
    if val.is_empty() {
        if src.get(*pos) != Some(&b')') || !is_known_ldap_attr(attr) {
            *pos = save;
            return false;
        }
        stats.empty_val_items += 1;
    }
    // Reject prose-like values with multiple spaces or random ciphertext symbol soup inside an assertion.
    if val.iter().filter(|&&b| b == b' ').count() >= 2 {
        *pos = save;
        return false;
    }
    if val.len() >= 12 {
        let mut sym_mask = 0u16;
        for &b in val {
            let bit = match b {
                b'?' => 0,
                b'^' => 1,
                b'~' => 2,
                b'[' | b']' => 3,
                b'{' | b'}' => 4,
                b'!' => 5,
                b'`' => 6,
                b'$' => 7,
                b'%' => 8,
                b'&' => 9,
                b'|' => 10,
                b',' => 11,
                b';' => 12,
                _ => continue,
            };
            sym_mask |= 1u16 << bit;
        }
        if sym_mask.count_ones() >= 4 {
            *pos = save;
            return false;
        }
    }

    stats.items += 1;
    // A wildcard widens the match only as a presence test (`=*`) or an open
    // end (`adm*`, `*min`): with stars only inside (`nB*sSzj`) the
    // assertion still pins both ends, and an injected one can only narrow
    // an AND filter.
    if has_wildcard && (val.first() == Some(&b'*') || val.last() == Some(&b'*')) {
        stats.wildcard_items += 1;
    }
    if has_hex {
        stats.hex_escapes += 1;
    }
    if is_known_ldap_attr(attr) {
        stats.known_attr_items += 1;
    }
    if src.get(*pos) == Some(&b')') {
        *pos += 1;
        stats.closed_filters += 1;
    } else {
        stats.unclosed_filters += 1;
    }
    true
}

fn has_nul_marker(rest: &[u8]) -> bool {
    rest.first() == Some(&0)
        || rest.starts_with(b"%00")
        || rest.starts_with(b"\\00")
        || rest.starts_with(b"\\x00")
}

fn detect_window(slice: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if !maybe_matches(profile) {
        return None;
    }

    // Explicit wildcard + NUL truncation or operator-breakout LDAP probes
    // (`*))%00`, `*))\0`, `*()|&'`, `*()|%26'`).
    let trimmed = slice.trim_ascii();
    if trimmed.starts_with(b"*)") {
        let mut p = 2usize;
        while p < trimmed.len() && trimmed[p] == b')' {
            p += 1;
        }
        if has_nul_marker(&trimmed[p..]) {
            return Some(Finding {
                tier: Tier::High,
                construct: "ldap.filter_injection",
                context: "ldap_nul_breakout",
                span: 0..trimmed.len(),
            });
        }
    }
    if trimmed == b"*()|&'" || trimmed.eq_ignore_ascii_case(b"*()|%26'") {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "ldap.filter_injection",
            context: "ldap_probe",
            span: 0..trimmed.len(),
        });
    }

    // Scan candidate filter starts:
    // 1. Boolean compound filter start `(&(` / `(|(` / `(!(`
    // 2. Breakout boundary `)(` immediately starting an LDAP filter item or boolean group
    let mut best: Option<Finding> = None;
    let mut i = 0usize;
    while i + 2 < slice.len() {
        let b = slice[i];
        let is_bool_start = b == b'('
            && matches!(slice.get(i + 1), Some(b'&' | b'|' | b'!'))
            && slice.get(i + 2) == Some(&b'(');
        let is_breakout_start = b == b')' && slice.get(i + 1) == Some(&b'(');

        if is_bool_start || is_breakout_start {
            let filter_start = if is_breakout_start { i + 1 } else { i };
            let mut pos = filter_start;
            let mut stats = ParseStats::default();

            // Skip one extra `(` in `admin*)((|userpassword=*)` breakout payloads.
            let mut extra_open = false;
            if is_breakout_start
                && slice.get(pos) == Some(&b'(')
                && slice.get(pos + 1) == Some(&b'(')
                && matches!(slice.get(pos + 2), Some(b'&' | b'|' | b'!'))
            {
                pos += 1;
                extra_open = true;
            }

            // Parse one or more adjacent filters (e.g. `)(uid=*))(|(uid=*` or `(|(uid=*)(cn=*))`).
            let mut loops = 0usize;
            while pos < slice.len() && loops < 8 {
                loops += 1;
                if slice[pos] == b'(' {
                    if !parse_filter(slice, &mut pos, 0, &mut stats) {
                        break;
                    }
                } else if slice[pos] == b')' {
                    pos += 1;
                } else {
                    break;
                }
            }

            let preceded_by_breakout = is_breakout_start
                || extra_open
                || (i > 0 && slice[i - 1] == b')')
                || (i >= 2 && slice[i - 2..i] == *b"*)");
            let has_trailing_nul = has_nul_marker(&slice[pos..]);
            let covers_whole = i == 0 && pos == slice.len() && stats.unclosed_filters == 0;

            // Judge strict RFC 4515 / RFC 4526 evidence.
            let judged: Option<(Tier, &'static str)> =
                if preceded_by_breakout && stats.absolute_ops > 0 {
                    // `admin)(&)`, `*)(&`, `)(|)` — RFC 4526 absolute filter breakout.
                    Some((Tier::High, "ldap.filter_injection"))
                } else if stats.bool_ops > 0 && stats.items > 0 {
                    // Distinguish standalone valid directory query (`(&(objectClass=user)(cn=John))`)
                    // from injection breakouts, wildcards, OR-bypasses, or NUL/hex evasions (#166).
                    let is_standalone_query = covers_whole
                        && !preceded_by_breakout
                        && stats.wildcard_items == 0
                        && stats.or_ops == 0
                        && stats.hex_escapes == 0
                        && !has_trailing_nul
                        && stats.empty_val_items == 0;
                    if is_standalone_query {
                        Some((Tier::Medium, "ldap.filter_standalone"))
                    } else if stats.wildcard_items > 0
                        || stats.known_attr_items > 0
                        || preceded_by_breakout
                        || has_trailing_nul
                        || stats.items >= 2
                    {
                        Some((Tier::High, "ldap.filter_injection"))
                    } else {
                        Some((Tier::Medium, "ldap.filter_injection"))
                    }
                } else if preceded_by_breakout
                    && stats.items > 0
                    && (stats.wildcard_items > 0
                        || has_trailing_nul
                        || (stats.known_attr_items > 0 && stats.empty_val_items == 0))
                {
                    if stats.wildcard_items > 0
                        || stats.items >= 2
                        || has_trailing_nul
                        || (stats.known_attr_items > 0 && stats.hex_escapes > 0)
                    {
                        Some((Tier::High, "ldap.filter_injection"))
                    } else {
                        Some((Tier::Medium, "ldap.filter_injection"))
                    }
                } else {
                    None
                };

            if let Some((mut tier, construct)) = judged {
                let span = i..pos.min(slice.len());
                let is_noisy = has_local_telemetry_noise(slice, span.clone());
                // Reject random unknown-attribute single-item collisions sandwiched inside
                // encrypted telemetry symbol soup on both sides (`)(M=nB*sSzj+NVX3bmj)`).
                if is_noisy
                    && tier != Tier::High
                    && stats.bool_ops == 0
                    && stats.known_attr_items == 0
                {
                    if pos > i {
                        i = pos;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                // #159: localized noise demotes Medium -> Low, never discards clean High.
                if tier == Tier::Medium && is_noisy {
                    tier = Tier::Low;
                }
                let candidate = Finding {
                    tier,
                    construct,
                    context: if preceded_by_breakout {
                        "ldap_breakout"
                    } else {
                        "ldap_filter"
                    },
                    span,
                };
                if best.as_ref().is_none_or(|cur| candidate.tier > cur.tier) {
                    best = Some(candidate);
                }
                if tier == Tier::High {
                    return best;
                }
            }
            if pos > i {
                i = pos;
                continue;
            }
        }
        i += 1;
    }

    best
}

/// Detect RFC 4515 / RFC 4526 LDAP filter injection in `input`.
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
        language: Some(Language::Ldap),
        reason: "scan_bytes_truncated",
        scanned_bytes,
        input_bytes: input.len(),
    });
    AnalysisOutcome {
        finding,
        incomplete,
    }
}
