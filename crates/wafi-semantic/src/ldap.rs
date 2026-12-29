//! RFC 4515 LDAP filter injection parser.
//!
//! Parses real LDAP search-filter syntax both standalone and after a host
//! filter breakout (`)(`, `*)`, `))`):
//! - Boolean compound filters: `(|(attr=val)...)`, `(&(attr=val)...)`, `(!(attr=val))`
//! - Attribute assertion items: `(attr=val)`, `(attr~=val)`, `(attr>=val)`, `(attr<=val)`,
//!   `(attr:=val)` (extensible match)
//! - RFC 4515 hex escapes inside assertion values (`\2a`, `\28`, `\29`, `\00`)
//!
//! Strict RFC 4515 grammar invariants prevent false positives on English
//! parenthesized prose, arithmetic expressions, regexes, and query strings:
//! - Boolean operators `&`, `|`, `!` MUST immediately follow `(` and be
//!   immediately followed by `(` (zero whitespace, per RFC 4515 §3).
//! - Attribute names MUST be valid RFC 4512 `attributedescription` (ASCII
//!   letter + `[A-Za-z0-9-;]` or numeric OID `1.2.840...`).

use crate::profile::{ByteClass, ByteProfile};
use crate::{Finding, Tier};

const MAX_SCAN_BYTES: usize = 16 * 1024;
const MAX_DEPTH: usize = 16;
const MAX_ITEMS: usize = 64;

/// Fast prefilter: LDAP filter injection always needs `(` and `=` (or `*)` + `(`),
/// and for boolean filters one of `&`, `|`, `!`, or `*`.
pub(crate) fn maybe_matches(profile: &ByteProfile) -> bool {
    profile.len >= 5
        && profile.has(ByteClass::Paren)
        && profile.has(ByteClass::Equals)
        && profile.has_alpha()
        && profile.has_any(
            ByteClass::Pipe as u32
                | ByteClass::Amp as u32
                | ByteClass::Bang as u32
                | ByteClass::OpPunct as u32,
        )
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
    items: usize,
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

/// Parse an RFC 4515 filter `(...)` starting at `src[pos] == b'('`.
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

    // 1. Boolean compound filter: `(&(...))`, `(|(...))`, `(!(...))`.
    if matches!(op, b'&' | b'|' | b'!') {
        if src.get(*pos + 1) != Some(&b'(') {
            *pos = save;
            return false;
        }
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

    // 2. Simple / substring / extensible item: `(attr=val)`, `(attr~=val)`, `(attr>=val)`, `(attr<=val)`.
    let attr_start = *pos;
    if is_attr_start(op) {
        *pos += 1;
        while *pos < src.len() && *pos - attr_start < 40 && is_attr_char(src[*pos]) {
            *pos += 1;
        }
    } else if op.is_ascii_digit() {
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
        *pos = save;
        return false;
    }
    let attr = &src[attr_start..*pos];
    if attr.is_empty() {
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

    // Assertion value: non-empty bytes up to `)` or EOF (rejects unescaped `(` or raw newlines).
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
    if val.is_empty() || val.len() > 128 {
        *pos = save;
        return false;
    }
    // Reject prose-like values with multiple spaces inside a single assertion.
    if val.iter().filter(|&&b| b == b' ').count() >= 2 {
        *pos = save;
        return false;
    }

    stats.items += 1;
    if has_wildcard {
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

/// Detect RFC 4515 LDAP filter injection in `input`.
pub(crate) fn detect(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if !maybe_matches(profile) {
        return None;
    }
    let slice = &input[..input.len().min(MAX_SCAN_BYTES)];
    if has_dense_telemetry_noise(slice) {
        return None;
    }

    // Scan candidate filter starts:
    // 1. Boolean compound filter start `(&(` / `(|(` / `(!(`
    // 2. Breakout boundary `)(` immediately starting an LDAP filter item or boolean group
    let mut best: Option<Finding> = None;
    let mut i = 0usize;
    while i + 4 < slice.len() {
        let b = slice[i];
        let is_bool_start = b == b'('
            && matches!(slice.get(i + 1), Some(b'&' | b'|' | b'!'))
            && slice.get(i + 2) == Some(&b'(');
        let is_breakout_start = b == b')' && slice.get(i + 1) == Some(&b'(');

        if is_bool_start || is_breakout_start {
            let filter_start = if is_breakout_start { i + 1 } else { i };
            let mut pos = filter_start;
            let mut stats = ParseStats::default();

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
                || (i > 0 && slice[i - 1] == b')')
                || (i >= 2 && slice[i - 2..i] == *b"*)");
            let has_trailing_nul = slice.get(pos) == Some(&0)
                || slice[pos..].starts_with(b"%00")
                || slice[pos..].starts_with(b"\\00");

            // Judge strict RFC 4515 evidence.
            let tier = if stats.bool_ops > 0 && stats.items > 0 {
                // `(|(uid=*))`, `admin)(|(password=*`, `(&(objectClass=*)(uid=*))`
                if stats.wildcard_items > 0
                    || stats.known_attr_items > 0
                    || preceded_by_breakout
                    || has_trailing_nul
                    || stats.items >= 2
                {
                    Some(Tier::High)
                } else {
                    Some(Tier::Medium)
                }
            } else if preceded_by_breakout
                && stats.items > 0
                && (stats.wildcard_items > 0 || stats.known_attr_items > 0 || has_trailing_nul)
            {
                // `admin)(uid=*)`, `*)(objectClass=*)`, `admin)(userPassword=a*)`
                if stats.wildcard_items > 0
                    || stats.items >= 2
                    || has_trailing_nul
                    || (stats.known_attr_items > 0 && stats.hex_escapes > 0)
                {
                    Some(Tier::High)
                } else {
                    Some(Tier::Medium)
                }
            } else {
                None
            };

            if let Some(tier) = tier {
                let candidate = Finding {
                    tier,
                    construct: "lookup.ldap_filter",
                    context: if preceded_by_breakout {
                        "ldap_breakout"
                    } else {
                        "ldap_filter"
                    },
                    span: i..pos.min(slice.len()),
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
