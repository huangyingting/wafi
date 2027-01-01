//! Path traversal and sensitive file access: normalises percent-encoding
//! (including double-encoding and overlong UTF-8 sequences), both `/` and `\`
//! separators, and NUL truncation, then checks root escapes and sensitive
//! target paths.

use crate::profile::{
    ByteClass, ByteProfile, contains_ci, find_byte, head_tail_slices, position_in,
};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;
const MAX_SEGMENTS: usize = 4096;

/// Detect Windows NTFS Alternate Data Stream (ADS) evasion (`index.php::$DATA`,
/// `web.config:$I30:$INDEX_ALLOCATION`, `file.asp:stream:$DATA`).
fn has_ntfs_ads(bytes: &[u8]) -> bool {
    if bytes.len() < 8 || !bytes.contains(&b':') || !bytes.contains(&b'$') {
        return false;
    }
    const ADS_MARKERS: &[&[u8]] = &[
        b"::$data",
        b":$data",
        b":$i30:$index_allocation",
        b":$index_allocation",
        b":$bitmap",
        b":$attribute_list",
    ];
    // Every marker starts with `:`, and only each one's first occurrence
    // counts: one pass over the colons.
    let mut seen = [false; ADS_MARKERS.len()];
    let mut i = 0;
    while let Some(k) = find_byte(&bytes[i..], b':') {
        let pos = i + k;
        for (m, seen) in ADS_MARKERS.iter().zip(&mut seen) {
            if !*seen
                && bytes
                    .get(pos..pos + m.len())
                    .is_some_and(|at| at.eq_ignore_ascii_case(m))
            {
                *seen = true;
                // Must follow a filename character (not a standalone marker).
                if pos > 0
                    && (bytes[pos - 1].is_ascii_alphanumeric()
                        || matches!(bytes[pos - 1], b'.' | b'_' | b'-'))
                {
                    return true;
                }
            }
        }
        i = pos + 1;
    }
    false
}

/// Fast prefilter: path attacks need `.`, `/`, `\`, `%`, or `:` + `$` (NTFS ADS).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    profile.len >= 3
        && (profile.has_any(
            ByteClass::Dot as u32
                | ByteClass::Slash as u32
                | ByteClass::Backslash as u32
                | ByteClass::Percent as u32,
        ) || (profile.has(ByteClass::Colon) && profile.has(ByteClass::Dollar)))
}

pub struct PathAnalyser;

impl Analyser for PathAnalyser {
    fn language(&self) -> Language {
        Language::Path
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

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct Normalized {
    bytes: Vec<u8>,
    had_encoded_path_char: bool,
    had_overlong_utf8: bool,
    had_backslash: bool,
    had_nul: bool,
}

/// Decode up to two rounds of `%XX` / `%uXXXX` (handling overlong UTF-8,
/// IIS malformed overlong `%c0%2e`/`%c1%1c`, 3-byte `%e0%80%af`, and Unicode
/// confusable slash/dot encodings) and truncate at NUL.
/// The bytes [`normalize`]'s pass over raw bytes acts on (NUL, `\`, the
/// leads of overlong and confusable sequences); the runs between are copied.
const RAW_PASS_BYTES: [bool; 256] = {
    let mut table = [false; 256];
    let bytes = [0u8, b'\\', 0xc0, 0xc1, 0xe0, 0xe2, 0xef, 0xf0];
    let mut k = 0;
    while k < bytes.len() {
        table[bytes[k] as usize] = true;
        k += 1;
    }
    table
};

fn normalize(input: &[u8], has_percent: bool) -> Normalized {
    let mut owned: Option<Vec<u8>> = None;
    let mut had_encoded_path_char = false;
    let mut had_overlong_utf8 = false;
    let mut had_backslash = input.contains(&b'\\');
    let mut had_nul = input.contains(&0);

    if has_percent {
        for _round in 0..2 {
            let cur: &[u8] = owned.as_deref().unwrap_or(input);
            if !cur.contains(&b'%') {
                break;
            }
            let mut next = Vec::with_capacity(cur.len());
            let mut changed = false;
            let mut i = 0;
            while i < cur.len() {
                // Bytes up to the next `%` are copied as they are.
                let j = find_byte(&cur[i..], b'%').map_or(cur.len(), |k| i + k);
                next.extend_from_slice(&cur[i..j]);
                i = j;
                if i == cur.len() {
                    break;
                }
                // IIS nibble-overflow encoding `%bg%qf` -> `/`.
                if cur[i] == b'%'
                    && i + 5 < cur.len()
                    && cur[i..i + 6].eq_ignore_ascii_case(b"%bg%qf")
                {
                    had_overlong_utf8 = true;
                    had_encoded_path_char = true;
                    next.push(b'/');
                    changed = true;
                    i += 6;
                    continue;
                }
                // IIS `%uXXXX` Unicode slash/dot confusables (`%u2215`, `%u2216`, `%uff0f`, `%uff3c`, `%uff0e`).
                if cur[i] == b'%'
                    && i + 5 < cur.len()
                    && (cur[i + 1] == b'u' || cur[i + 1] == b'U')
                    && let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
                        hex_val(cur[i + 2]),
                        hex_val(cur[i + 3]),
                        hex_val(cur[i + 4]),
                        hex_val(cur[i + 5]),
                    )
                {
                    let cp =
                        ((d0 as u32) << 12) | ((d1 as u32) << 8) | ((d2 as u32) << 4) | (d3 as u32);
                    let mapped = match cp {
                        0x002f | 0x2215 | 0xff0f => Some(b'/'),
                        0x005c | 0x2216 | 0xff3c => {
                            had_backslash = true;
                            Some(b'\\')
                        }
                        0x002e | 0xff0e => Some(b'.'),
                        _ => None,
                    };
                    if let Some(ch) = mapped {
                        had_overlong_utf8 |= cp > 0x7f;
                        had_encoded_path_char = true;
                        next.push(ch);
                        changed = true;
                        i += 6;
                        continue;
                    }
                }
                if cur[i] == b'%'
                    && i + 2 < cur.len()
                    && let (Some(hi), Some(lo)) = (hex_val(cur[i + 1]), hex_val(cur[i + 2]))
                {
                    let b = (hi << 4) | lo;
                    // 3-byte overlong UTF-8: `%e0%80%af` (`/`), `%e0%80%ae` (`.`), `%e0%81%9c` (`\`).
                    // Check for 4-byte overlong UTF-8 (`%f0%80%80%af` = `/`, `%f0%80%80%ae` = `.`, `%f0%80%81%9c` = `\`).
                    if b == 0xf0
                        && i + 11 < cur.len()
                        && cur[i + 3] == b'%'
                        && cur[i + 6] == b'%'
                        && cur[i + 9] == b'%'
                        && let (Some(h2), Some(l2), Some(h3), Some(l3), Some(h4), Some(l4)) = (
                            hex_val(cur[i + 4]),
                            hex_val(cur[i + 5]),
                            hex_val(cur[i + 7]),
                            hex_val(cur[i + 8]),
                            hex_val(cur[i + 10]),
                            hex_val(cur[i + 11]),
                        )
                    {
                        let b2 = (h2 << 4) | l2;
                        let b3 = (h3 << 4) | l3;
                        let b4 = (h4 << 4) | l4;
                        if b2 == 0x80 && (b3 == 0x80 || b3 == 0x81) && (b4 & 0xc0) == 0x80 {
                            let cp = ((b3 as u32 & 0x3f) << 6) | (b4 as u32 & 0x3f);
                            if cp == b'/' as u32 || cp == b'\\' as u32 || cp == b'.' as u32 {
                                had_overlong_utf8 = true;
                                had_encoded_path_char = true;
                                next.push(cp as u8);
                                changed = true;
                                i += 12;
                                continue;
                            }
                        }
                    }
                    if b == 0xe0
                        && i + 8 < cur.len()
                        && cur[i + 3] == b'%'
                        && cur[i + 6] == b'%'
                        && let (Some(h2), Some(l2), Some(h3), Some(l3)) = (
                            hex_val(cur[i + 4]),
                            hex_val(cur[i + 5]),
                            hex_val(cur[i + 7]),
                            hex_val(cur[i + 8]),
                        )
                    {
                        let b2 = (h2 << 4) | l2;
                        let b3 = (h3 << 4) | l3;
                        if (b2 & 0xc0) == 0x80 && (b3 & 0xc0) == 0x80 {
                            let cp = ((b2 as u32 & 0x3f) << 6) | (b3 as u32 & 0x3f);
                            if cp == b'/' as u32 || cp == b'\\' as u32 || cp == b'.' as u32 {
                                had_overlong_utf8 = true;
                                had_encoded_path_char = true;
                                next.push(cp as u8);
                                changed = true;
                                i += 9;
                                continue;
                            }
                        }
                    }
                    // Check for 2-byte overlong UTF-8 (standard + IIS malformed `%c0%2e`, `%c0%2f`, `%c1%1c`).
                    if (b == 0xc0 || b == 0xc1)
                        && i + 5 < cur.len()
                        && cur[i + 3] == b'%'
                        && let (Some(hi2), Some(lo2)) = (hex_val(cur[i + 4]), hex_val(cur[i + 5]))
                    {
                        let b2 = (hi2 << 4) | lo2;
                        let cp = if (b2 & 0xc0) == 0x80 {
                            Some(((b as u32 & 0x1f) << 6) | (b2 as u32 & 0x3f))
                        } else if b == 0xc0 && (b2 == b'.' || b2 == b'/') {
                            Some(b2 as u32)
                        } else if b == 0xc1 && b2 == 0x1c {
                            Some(b'\\' as u32)
                        } else {
                            None
                        };
                        if let Some(cp) = cp
                            && (cp == b'/' as u32 || cp == b'\\' as u32 || cp == b'.' as u32)
                        {
                            had_overlong_utf8 = true;
                            had_encoded_path_char = true;
                            next.push(cp as u8);
                            changed = true;
                            i += 6;
                            continue;
                        }
                    }
                    // IIS malformed `%c0.` / `%c0/` (literal ASCII byte after `%c0`).
                    if b == 0xc0 && i + 3 < cur.len() && (cur[i + 3] == b'.' || cur[i + 3] == b'/')
                    {
                        had_overlong_utf8 = true;
                        had_encoded_path_char = true;
                        next.push(cur[i + 3]);
                        changed = true;
                        i += 4;
                        continue;
                    }
                    if b == b'/' || b == b'\\' || b == b'.' {
                        had_encoded_path_char = true;
                    }
                    if b == b'\\' {
                        had_backslash = true;
                    }
                    if b == 0 {
                        had_nul = true;
                    }
                    next.push(b);
                    changed = true;
                    i += 3;
                    continue;
                }
                next.push(cur[i]);
                i += 1;
            }
            if !changed {
                break;
            }
            owned = Some(next);
        }
    }

    let cur: &[u8] = owned.as_deref().unwrap_or(input);
    // Also catch raw overlong UTF-8 bytes and Unicode confusable slashes/dots in `cur`.
    let mut cleaned = Vec::with_capacity(cur.len());
    let mut i = 0;
    while i < cur.len() {
        let run = position_in(&RAW_PASS_BYTES, &cur[i..]).unwrap_or(cur.len() - i);
        cleaned.extend_from_slice(&cur[i..i + run]);
        i += run;
        if i == cur.len() {
            break;
        }
        if cur[i] == 0 {
            had_nul = true;
            // NUL-split traversal smuggling (`.%00./`, `/%00../`): skip NUL between
            // path dots/slashes so `..` still reassembles, while preserving trailing
            // NUL extension truncation (`etc/passwd%00.jpg`).
            let prev_is_path = cleaned
                .last()
                .is_some_and(|&c| matches!(c, b'.' | b'/' | b'\\'));
            let next_is_path = cur
                .get(i + 1)
                .is_some_and(|&c| matches!(c, b'.' | b'/' | b'\\'));
            if prev_is_path && next_is_path {
                i += 1;
                continue;
            }
            break;
        }
        // Raw 4-byte overlong UTF-8 (`0xF0 0x80 0x80..0x81 0x80..0xBF`).
        if i + 3 < cur.len()
            && cur[i] == 0xf0
            && cur[i + 1] == 0x80
            && (cur[i + 2] == 0x80 || cur[i + 2] == 0x81)
            && (cur[i + 3] & 0xc0) == 0x80
        {
            let cp = ((cur[i + 2] as u32 & 0x3f) << 6) | (cur[i + 3] as u32 & 0x3f);
            let mapped = match cp {
                0x2f => Some(b'/'),
                0x5c => {
                    had_backslash = true;
                    Some(b'/')
                }
                0x2e => Some(b'.'),
                _ => None,
            };
            if let Some(ch) = mapped {
                had_overlong_utf8 = true;
                cleaned.push(ch);
                i += 4;
                continue;
            }
        }
        // Raw 3-byte overlong (`0xE0 0x80 0xAF`/`0xAE`) and Unicode confusables:
        // U+2215 (E2 88 95 `/`), U+2044 (E2 81 84 `/`), U+2216 (E2 88 96 `\`),
        // U+FF0F (EF BC 8F `/`), U+FF3C (EF BC BC `\`), U+FF0E (EF BC 8E `.`),
        // U+FE12 (EF B8 92 `.`).
        if i + 2 < cur.len() {
            let tri = [cur[i], cur[i + 1], cur[i + 2]];
            let mapped = match tri {
                [0xe2, 0x88, 0x95] | [0xe2, 0x81, 0x84] | [0xef, 0xbc, 0x8f] => Some(b'/'),
                [0xe2, 0x88, 0x96] | [0xef, 0xbc, 0xbc] => {
                    had_backslash = true;
                    Some(b'/')
                }
                [0xef, 0xbc, 0x8e] | [0xef, 0xb8, 0x92] => Some(b'.'),
                [0xe0, b2, b3] if (b2 & 0xc0) == 0x80 && (b3 & 0xc0) == 0x80 => {
                    let cp = ((b2 as u32 & 0x3f) << 6) | (b3 as u32 & 0x3f);
                    match cp {
                        0x2f => Some(b'/'),
                        0x5c => {
                            had_backslash = true;
                            Some(b'/')
                        }
                        0x2e => Some(b'.'),
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some(ch) = mapped {
                had_overlong_utf8 = true;
                cleaned.push(ch);
                i += 3;
                continue;
            }
        }
        if (cur[i] == 0xc0 || cur[i] == 0xc1) && i + 1 < cur.len() {
            let b = cur[i];
            let b2 = cur[i + 1];
            let cp = if (b2 & 0xc0) == 0x80 {
                Some(((b as u32 & 0x1f) << 6) | (b2 as u32 & 0x3f))
            } else if b == 0xc0 && (b2 == b'.' || b2 == b'/') {
                Some(b2 as u32)
            } else if b == 0xc1 && b2 == 0x1c {
                Some(b'\\' as u32)
            } else {
                None
            };
            if let Some(cp) = cp
                && (cp == b'/' as u32 || cp == b'\\' as u32 || cp == b'.' as u32)
            {
                had_overlong_utf8 = true;
                if cp == b'\\' as u32 {
                    had_backslash = true;
                    cleaned.push(b'/');
                } else {
                    cleaned.push(cp as u8);
                }
                i += 2;
                continue;
            }
        }
        if cur[i] == b'\\' {
            had_backslash = true;
            cleaned.push(b'/');
        } else {
            cleaned.push(cur[i]);
        }
        i += 1;
    }

    Normalized {
        bytes: cleaned,
        had_encoded_path_char,
        had_overlong_utf8,
        had_backslash,
        had_nul,
    }
}

const SENSITIVE_TAIL_FILES: &[&[u8]] = &[
    b"etc/passwd",
    b"etc/shadow",
    b"etc/hosts",
    b"proc/self/environ",
    b"proc/self/cmdline",
    b"windows/win.ini",
    b"winnt/win.ini",
    b"boot.ini",
    b"win.ini",
    b".git/config",
    b".ssh/id_rsa",
    b".aws/credentials",
    b".aws/config",
    b".docker/config.json",
    b".kube/config",
    b"web-inf/web.xml",
    b"wp-config.php",
    b"composer.json",
    b"httpd.conf",
    b"smb.conf",
    b"php.ini",
    b"pure-ftpd.conf",
    b"console.portal",
    b".env",
    b".htaccess",
    b".htpasswd",
    b".forward",
];

const SENSITIVE_TRAVERSAL_EXTS: &[&[u8]] = &[
    b".conf",
    b".ini",
    b".xml",
    b".env",
    b".key",
    b".pem",
    b".htpasswd",
    b".portal",
];

fn ends_with_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack[haystack.len() - needle.len()..].eq_ignore_ascii_case(needle)
}

fn is_windows_drive(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

/// Check for PHP / archive LFI stream wrappers (`php://filter/...`, `phar://`, `expect://`)
/// in a single pass over `://` occurrences.
fn has_lfi_wrapper(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i + 2 < bytes.len() {
        let Some(k) = find_byte(&bytes[i..bytes.len() - 2], b':') else {
            break;
        };
        i += k;
        if bytes[i + 1] == b'/' && bytes[i + 2] == b'/' {
            let prefix = &bytes[..i];
            let suffix = &bytes[i + 3..];
            if ends_with_ci(prefix, b"php") {
                if [b"filter".as_slice(), b"input", b"fd", b"memory", b"temp"]
                    .iter()
                    .any(|s| suffix.len() >= s.len() && suffix[..s.len()].eq_ignore_ascii_case(s))
                {
                    return true;
                }
            } else if ends_with_ci(prefix, b"phar")
                || ends_with_ci(prefix, b"expect")
                || ends_with_ci(prefix, b"zip")
                || ends_with_ci(prefix, b"compress.zlib")
            {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

/// Fast single-pass check on a lowercased `/`-prefixed canonical path against `SENSITIVE_PATHS`.
fn contains_sensitive_path_lower(abs_canon: &[u8]) -> bool {
    let mut i = 0;
    while i < abs_canon.len() {
        if abs_canon[i] == b'/' && i + 1 < abs_canon.len() {
            let rest = &abs_canon[i..];
            let matched = match rest[1] {
                b'e' => {
                    rest.starts_with(b"/etc/")
                        && [
                            b"/etc/passwd".as_slice(),
                            b"/etc/shadow",
                            b"/etc/hosts",
                            b"/etc/group",
                            b"/etc/issue",
                            b"/etc/crontab",
                            b"/etc/ssh/",
                            b"/etc/ftp",
                            b"/etc/opt/",
                            b"/etc/httpd/",
                            b"/etc/nginx/",
                            b"/etc/apache",
                            b"/etc/mysql/",
                            b"/etc/php",
                            b"/etc/kubernetes/",
                        ]
                        .iter()
                        .any(|p| rest.starts_with(p))
                }
                b'v' => {
                    rest.starts_with(b"/var/log/")
                        || rest.starts_with(b"/var/cron/")
                        || rest.starts_with(b"/var/run/secrets/kubernetes.io/")
                        || rest.starts_with(b"/vpns/cfg/smb.conf")
                }
                b'u' => {
                    rest.starts_with(b"/usr/local/etc/")
                        || rest.starts_with(b"/usr/apache/conf/")
                        || rest.starts_with(b"/usr/local/php")
                }
                b'p' => {
                    if let Some(after_proc) = rest.strip_prefix(b"/proc/") {
                        let proc_tail = if let Some(t) = after_proc.strip_prefix(b"self/") {
                            Some(t)
                        } else {
                            let digits = after_proc
                                .iter()
                                .take_while(|&&c| c.is_ascii_digit())
                                .count();
                            if digits > 0 && after_proc.get(digits) == Some(&b'/') {
                                Some(&after_proc[digits + 1..])
                            } else {
                                None
                            }
                        };
                        after_proc.starts_with(b"version")
                            || proc_tail.is_some_and(|t| {
                                t.starts_with(b"environ")
                                    || t.starts_with(b"cmdline")
                                    || t.starts_with(b"maps")
                                    || t.starts_with(b"fd/")
                                    || t.starts_with(b"status")
                            })
                    } else {
                        false
                    }
                }
                b'a' => {
                    rest.starts_with(b"/actuator/")
                        && [
                            b"/actuator/heapdump".as_slice(),
                            b"/actuator/env",
                            b"/actuator/mappings",
                            b"/actuator/beans",
                            b"/actuator/jolokia",
                            b"/actuator/gateway/routes",
                            b"/actuator/configprops",
                            b"/actuator/threaddump",
                        ]
                        .iter()
                        .any(|p| rest.starts_with(p))
                }
                b'd' => rest.starts_with(b"/dev/cmdb/sslvpn_websession"),
                b'w' => {
                    rest.starts_with(b"/windows/win.ini")
                        || rest.starts_with(b"/winnt/win.ini")
                        || rest.starts_with(b"/windows/system32/")
                        || rest.starts_with(b"/web-inf/web.xml")
                        || rest.starts_with(b"/wp-config.php")
                }
                b'b' => rest.starts_with(b"/boot.ini"),
                b'i' => rest.starts_with(b"/inetpub/wwwroot/"),
                b'.' => {
                    rest.starts_with(b"/.git/config")
                        || rest.starts_with(b"/.git/head")
                        || rest.starts_with(b"/.svn/")
                        || rest.starts_with(b"/.ssh/id_rsa")
                        || rest.starts_with(b"/.ssh/authorized_keys")
                        || rest.starts_with(b"/.aws/credentials")
                        || rest.starts_with(b"/.aws/config")
                        || rest.starts_with(b"/.docker/config.json")
                        || rest.starts_with(b"/.kube/config")
                }
                b'm' => rest.starts_with(b"/meta-inf/"),
                _ => false,
            };
            if matched {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// O(1) first-byte check: could `raw_seg` be a traversal segment or the start
/// of any sensitive path / dotenv variant?
#[inline]
fn seg_could_trigger_sensitive_or_traversal(raw_seg: &[u8], has_slash: bool) -> bool {
    // Nginx off-by-slash alias traversal: `/static../secret` (segment ending with `..`).
    if has_slash
        && raw_seg.len() > 2
        && raw_seg.ends_with(b"..")
        && raw_seg[0].is_ascii_alphanumeric()
    {
        return true;
    }
    let first = raw_seg[0].to_ascii_lowercase();
    match first {
        b'.' => {
            if raw_seg.len() >= 2 && raw_seg[1] == b'.' {
                // `..`, `..;...`, `....`
                let seg = match raw_seg.iter().position(|&b| b == b';') {
                    Some(pos) => &raw_seg[..pos],
                    None => raw_seg,
                };
                if seg == b".." || (has_slash && seg.len() >= 4 && seg.iter().all(|&b| b == b'.')) {
                    return true;
                }
            }
            raw_seg.eq_ignore_ascii_case(b".git")
                || raw_seg.eq_ignore_ascii_case(b".svn")
                || raw_seg.eq_ignore_ascii_case(b".ssh")
                || raw_seg.eq_ignore_ascii_case(b".aws")
                || raw_seg.eq_ignore_ascii_case(b".docker")
                || raw_seg.eq_ignore_ascii_case(b".kube")
                || raw_seg.eq_ignore_ascii_case(b".env")
                || raw_seg.eq_ignore_ascii_case(b".env~")
                || (raw_seg.len() > 5 && raw_seg[..5].eq_ignore_ascii_case(b".env."))
                || raw_seg.eq_ignore_ascii_case(b".htaccess")
                || raw_seg.eq_ignore_ascii_case(b".htpasswd")
                || raw_seg.eq_ignore_ascii_case(b".forward")
        }
        b'a' => raw_seg.eq_ignore_ascii_case(b"actuator"),
        b'e' => raw_seg.eq_ignore_ascii_case(b"etc"),
        b'v' => raw_seg.eq_ignore_ascii_case(b"var") || raw_seg.eq_ignore_ascii_case(b"vpns"),
        b'u' => raw_seg.eq_ignore_ascii_case(b"usr"),
        b'p' => {
            raw_seg.eq_ignore_ascii_case(b"proc")
                || raw_seg.eq_ignore_ascii_case(b"php.ini")
                || raw_seg.eq_ignore_ascii_case(b"pure-ftpd.conf")
        }
        b'd' => raw_seg.eq_ignore_ascii_case(b"dev"),
        b'w' => {
            raw_seg.eq_ignore_ascii_case(b"windows")
                || raw_seg.eq_ignore_ascii_case(b"winnt")
                || raw_seg.eq_ignore_ascii_case(b"win.ini")
                || raw_seg.eq_ignore_ascii_case(b"web-inf")
                || (raw_seg.len() >= 13 && raw_seg[..13].eq_ignore_ascii_case(b"wp-config.php"))
        }
        b'b' => raw_seg.len() >= 8 && raw_seg[..8].eq_ignore_ascii_case(b"boot.ini"),
        b'i' => raw_seg.eq_ignore_ascii_case(b"inetpub"),
        b'm' => raw_seg.eq_ignore_ascii_case(b"meta-inf"),
        b'c' => {
            raw_seg.eq_ignore_ascii_case(b"composer.json")
                || raw_seg.eq_ignore_ascii_case(b"console.portal")
        }
        b'h' => raw_seg.eq_ignore_ascii_case(b"httpd.conf"),
        b's' => raw_seg.eq_ignore_ascii_case(b"smb.conf"),
        _ => false,
    }
}

/// Detect Windows UNC network share paths (`\\host\share\file`) used for SMB NTLM relay / RFI.
fn is_windows_unc_share(raw: &[u8]) -> bool {
    let trimmed = raw.trim_ascii_start();
    let Some(rest) = trimmed.strip_prefix(b"\\\\") else {
        return false;
    };
    let Some(sep) = rest.iter().position(|&b| b == b'\\') else {
        return false;
    };
    let host = &rest[..sep];
    let after = &rest[sep + 1..];
    !host.is_empty()
        && host.len() <= 128
        && host
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !after.is_empty()
        && after[0].is_ascii_alphanumeric()
}

/// Detect path traversal or sensitive file access in `input`.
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
    if profile.has(ByteClass::Backslash) && is_windows_unc_share(slice) {
        return (
            Some(Finding {
                tier: Tier::Medium,
                construct: "path.unc_share",
                context: "path",
                span: 0..slice.len(),
            }),
            false,
        );
    }
    let needs_norm = profile.has_any(
        ByteClass::Percent as u32
            | ByteClass::Backslash as u32
            | ByteClass::Nul as u32
            | ByteClass::High as u32,
    );

    if !needs_norm {
        if profile.has(ByteClass::Colon) {
            if profile.has(ByteClass::Slash) && has_lfi_wrapper(slice) {
                return (
                    Some(Finding {
                        tier: Tier::High,
                        construct: "path.lfi_wrapper",
                        context: "path",
                        span: 0..slice.len(),
                    }),
                    false,
                );
            }
            if profile.has(ByteClass::Dollar) && has_ntfs_ads(slice) {
                return (
                    Some(Finding {
                        tier: Tier::High,
                        construct: "path.ntfs_ads",
                        context: "path",
                        span: 0..slice.len(),
                    }),
                    false,
                );
            }
        }
        let has_slash = profile.has(ByteClass::Slash);
        let mut seg_over_budget = false;
        let maybe_interesting = if !has_slash {
            !slice.is_empty()
                && slice != b"."
                && seg_could_trigger_sensitive_or_traversal(slice, false)
        } else {
            let mut hit = false;
            let mut non_empty = 0usize;
            for raw_seg in slice.split(|&b| b == b'/') {
                if raw_seg.is_empty() || raw_seg == b"." {
                    continue;
                }
                non_empty += 1;
                if non_empty > MAX_SEGMENTS {
                    seg_over_budget = true;
                    break;
                }
                if seg_could_trigger_sensitive_or_traversal(raw_seg, true) {
                    hit = true;
                    break;
                }
            }
            hit
        };
        if !maybe_interesting {
            return (None, seg_over_budget);
        }
        return detect_normalized(slice, slice, false, false, false, false);
    }

    let norm = normalize(slice, profile.has(ByteClass::Percent));
    if !norm.had_overlong_utf8
        && !norm.had_nul
        && !has_lfi_wrapper(&norm.bytes)
        && !has_ntfs_ads(&norm.bytes)
    {
        let has_slash = norm.bytes.contains(&b'/');
        let mut maybe_interesting = false;
        let mut seg_over_budget = false;
        let mut non_empty = 0usize;
        for raw_seg in norm.bytes.split(|&b| b == b'/') {
            if raw_seg.is_empty() || raw_seg == b"." {
                continue;
            }
            non_empty += 1;
            if non_empty > MAX_SEGMENTS {
                seg_over_budget = true;
                break;
            }
            if seg_could_trigger_sensitive_or_traversal(raw_seg, has_slash) {
                maybe_interesting = true;
                break;
            }
        }
        if !maybe_interesting {
            return (None, seg_over_budget);
        }
    }
    detect_normalized(
        slice,
        &norm.bytes,
        norm.had_encoded_path_char,
        norm.had_overlong_utf8,
        norm.had_backslash,
        norm.had_nul,
    )
}

pub fn inspect_with_profile(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    if !maybe_matches(profile) {
        return AnalysisOutcome::default();
    }
    let (head, tail) = head_tail_slices(input, MAX_SCAN_BYTES);
    let (mut best, mut seg_over) = if tail.is_none() {
        detect_window(head, profile)
    } else {
        let hp = profile.head_profile(input, MAX_SCAN_BYTES);
        detect_window(head, &hp)
    };
    let mut incomplete = None;
    if let Some((tail_offset, tail_slice)) = tail {
        if best.as_ref().is_none_or(|b| b.tier < Tier::High) {
            let tp = profile.tail_profile(input, MAX_SCAN_BYTES);
            let (tf, tseg) = detect_window(tail_slice, &tp);
            seg_over |= tseg;
            if let Some(mut tf) = tf {
                tf.span = (tf.span.start + tail_offset).min(input.len())
                    ..(tf.span.end + tail_offset).min(input.len());
                if best.as_ref().is_none_or(|cur| tf.tier > cur.tier) {
                    best = Some(tf);
                }
            }
        }
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Path),
            reason: "scan_bytes_truncated",
            scanned_bytes: head.len() + tail_slice.len(),
            input_bytes: input.len(),
        });
    }
    if seg_over && incomplete.is_none() {
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Path),
            reason: "segment_budget",
            scanned_bytes: input.len().min(MAX_SCAN_BYTES),
            input_bytes: input.len(),
        });
    }
    AnalysisOutcome {
        finding: best,
        incomplete,
    }
}

fn detect_normalized(
    slice: &[u8],
    path: &[u8],
    had_encoded_path_char: bool,
    had_overlong_utf8: bool,
    had_backslash: bool,
    had_nul: bool,
) -> (Option<Finding>, bool) {
    if has_lfi_wrapper(path) {
        return (
            Some(Finding {
                tier: Tier::High,
                construct: "path.lfi_wrapper",
                context: "path",
                span: 0..slice.len(),
            }),
            false,
        );
    }
    if has_ntfs_ads(path) {
        return (
            Some(Finding {
                tier: Tier::High,
                construct: "path.ntfs_ads",
                context: "path",
                span: 0..slice.len(),
            }),
            false,
        );
    }

    let mut stack: Vec<&[u8]> = Vec::new();
    let mut escape_depth = 0usize;
    let mut parent_segments = 0usize;
    let mut had_path_param_traversal = false;
    let mut had_stripped_traversal = false;
    let mut had_alias_traversal = false;
    let mut seg_after_alias = false;
    let mut non_empty_segs = 0usize;
    let mut seg_over_budget = false;

    let has_slash = path.contains(&b'/');
    for raw_seg in path.split(|&b| b == b'/') {
        if raw_seg.is_empty() || raw_seg == b"." {
            continue;
        }
        non_empty_segs += 1;
        if non_empty_segs > MAX_SEGMENTS {
            seg_over_budget = true;
            if parent_segments > 0 {
                return (
                    Some(Finding {
                        tier: Tier::Medium,
                        construct: "path.over_budget",
                        context: "path",
                        span: 0..slice.len(),
                    }),
                    true,
                );
            }
            break;
        }
        if had_alias_traversal {
            seg_after_alias = true;
        }
        // Tomcat / servlet matrix parameter on `..`: `..;/` or `..;a=b/`.
        let (seg, had_semi) = match raw_seg.iter().position(|&b| b == b';') {
            Some(pos) => (&raw_seg[..pos], true),
            None => (raw_seg, false),
        };
        if seg == b".." {
            parent_segments += 1;
            if had_semi {
                had_path_param_traversal = true;
            }
            if stack.pop().is_none() {
                escape_depth += 1;
            }
        } else if has_slash && seg.len() >= 4 && seg.iter().all(|&b| b == b'.') {
            // Single-pass `../` strip-filter bypass (`....//`, `....\/`).
            parent_segments += 1;
            had_stripped_traversal = true;
            if stack.pop().is_none() {
                escape_depth += 1;
            }
        } else {
            // Nginx off-by-slash alias traversal (`/static../secret`): alphanumeric
            // segment ending directly with `..` followed by `/<target>` (#163).
            if has_slash
                && seg.len() > 2
                && seg.ends_with(b"..")
                && seg[..seg.len() - 2]
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                had_alias_traversal = true;
            }
            stack.push(raw_seg);
        }
    }

    // Reconstruct canonical lowercased path from remaining stack segments.
    let mut abs_canon = Vec::with_capacity(path.len() + 1);
    abs_canon.push(b'/');
    for (idx, seg) in stack.iter().enumerate() {
        if idx > 0 {
            abs_canon.push(b'/');
        }
        for &b in *seg {
            abs_canon.push(b.to_ascii_lowercase());
        }
    }
    let canon = &abs_canon[1..];

    let is_static_webjar_asset = parent_segments == 0
        && contains_ci(&abs_canon, b"/meta-inf/")
        && [
            b".css".as_slice(),
            b".js",
            b".png",
            b".jpg",
            b".jpeg",
            b".gif",
            b".svg",
            b".woff",
            b".woff2",
            b".ttf",
            b".eot",
            b".ico",
            b".map",
        ]
        .iter()
        .any(|ext| canon.ends_with(ext));
    let has_dotenv_variant = stack.iter().any(|seg| {
        if seg.eq_ignore_ascii_case(b".env~") {
            return true;
        }
        if seg.len() > 5 && seg[..5].eq_ignore_ascii_case(b".env.") {
            let suffix = &seg[5..];
            !suffix.eq_ignore_ascii_case(b"example")
                && !suffix.eq_ignore_ascii_case(b"sample")
                && !suffix.eq_ignore_ascii_case(b"template")
                && suffix
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        } else {
            false
        }
    });
    let hits_sensitive = has_dotenv_variant
        || (!is_static_webjar_asset && contains_sensitive_path_lower(&abs_canon))
        || SENSITIVE_TAIL_FILES.iter().any(|f| {
            canon.ends_with(f)
                && (canon.len() == f.len() || canon.get(canon.len() - f.len() - 1) == Some(&b'/'))
        });
    let hits_sensitive_ext = parent_segments > 0
        && SENSITIVE_TRAVERSAL_EXTS
            .iter()
            .any(|ext| canon.ends_with(ext));

    if had_overlong_utf8 && (parent_segments > 0 || hits_sensitive) {
        return (
            Some(Finding {
                tier: Tier::High,
                construct: "path.overlong_encoding",
                context: "path",
                span: 0..slice.len(),
            }),
            seg_over_budget,
        );
    }

    if (escape_depth > 0 || parent_segments > 0) && (hits_sensitive || hits_sensitive_ext) {
        return (
            Some(Finding {
                tier: Tier::High,
                construct: "path.traversal_sensitive",
                context: "path",
                span: 0..slice.len(),
            }),
            seg_over_budget,
        );
    }

    // Tomcat matrix-parameter traversal `..;/`, doubled `....//`, or nginx alias `/static../secret`.
    if had_path_param_traversal
        || had_stripped_traversal
        || (had_alias_traversal && seg_after_alias && path.starts_with(b"/"))
    {
        return (
            Some(Finding {
                tier: Tier::High,
                construct: "path.traversal",
                context: "path",
                span: 0..slice.len(),
            }),
            seg_over_budget,
        );
    }

    // Direct absolute/drive/home/UNC sensitive system file path (e.g. `/etc/passwd`, `~/.aws/credentials`, `C:\Windows\win.ini`).
    let is_abs_or_drive =
        path.starts_with(b"/") || path.starts_with(b"~/") || is_windows_drive(path);
    let embedded_unix_target = contains_ci(&abs_canon, b"/etc/passwd")
        || contains_ci(&abs_canon, b"/etc/shadow")
        || contains_ci(&abs_canon, b"/proc/self/environ")
        || contains_ci(&abs_canon, b"/proc/self/cmdline");
    if hits_sensitive
        && (is_abs_or_drive
            || parent_segments > 0
            || had_nul
            || had_encoded_path_char
            || embedded_unix_target
            || contains_ci(canon, b"web-inf/web.xml"))
    {
        // A file API opens the whole value: words after the path
        // (`/etc/nginx/nginx.conf is where ...`, #166) name another file,
        // unless a NUL or an encoding cuts or hides them.
        let prose_after_path = parent_segments == 0
            && !had_nul
            && !had_encoded_path_char
            && path
                .iter()
                .any(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
        return (
            Some(Finding {
                tier: if prose_after_path {
                    Tier::Medium
                } else {
                    Tier::High
                },
                construct: "path.sensitive_file",
                context: "path",
                span: 0..slice.len(),
            }),
            seg_over_budget,
        );
    }

    // Root-escaping traversal without a known sensitive filename.
    if escape_depth >= 2
        || (escape_depth >= 1 && (had_encoded_path_char || had_backslash || had_nul))
        || (parent_segments >= 1 && had_encoded_path_char)
    {
        return (
            Some(Finding {
                tier: Tier::Medium,
                construct: "path.traversal",
                context: "path",
                span: 0..slice.len(),
            }),
            seg_over_budget,
        );
    }

    // Deep relative `../..` even inside a path (e.g. `a/b/../../../c` -> escape_depth 1, parent_segments >= 3).
    if parent_segments >= 3 && escape_depth >= 1 {
        return (
            Some(Finding {
                tier: Tier::Medium,
                construct: "path.traversal",
                context: "path",
                span: 0..slice.len(),
            }),
            seg_over_budget,
        );
    }

    // Single unencoded `../foo` — low confidence (could be a benign relative URL).
    if escape_depth == 1 {
        return (
            Some(Finding {
                tier: Tier::Low,
                construct: "path.relative_parent",
                context: "path",
                span: 0..slice.len(),
            }),
            seg_over_budget,
        );
    }

    (None, seg_over_budget)
}
