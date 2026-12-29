//! Path traversal and sensitive file access: normalises percent-encoding
//! (including double-encoding and overlong UTF-8 sequences), both `/` and `\`
//! separators, and NUL truncation, then checks root escapes and sensitive
//! target paths.

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};

const MAX_INPUT_BYTES: usize = 32 * 1024;
const MAX_SEGMENTS: usize = 512;

/// Fast prefilter: path attacks need `.`, `/`, `\`, or `%`.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    profile.len >= 3
        && profile.has_any(
            ByteClass::Dot as u32
                | ByteClass::Slash as u32
                | ByteClass::Backslash as u32
                | ByteClass::Percent as u32,
        )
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

/// Decode up to two rounds of `%XX` (handling overlong UTF-8 path bytes like
/// `%c0%af` -> `/`, `%c0%ae` -> `.`, `%c1%9c` -> `\`) and truncate at NUL.
fn normalize(input: &[u8]) -> Normalized {
    let mut cur = input.to_vec();
    let mut had_encoded_path_char = false;
    let mut had_overlong_utf8 = false;
    let mut had_backslash = input.contains(&b'\\');
    let mut had_nul = input.contains(&0);

    for _round in 0..2 {
        if !cur.contains(&b'%') {
            break;
        }
        let mut next = Vec::with_capacity(cur.len());
        let mut changed = false;
        let mut i = 0;
        while i < cur.len() {
            if cur[i] == b'%'
                && i + 2 < cur.len()
                && let (Some(hi), Some(lo)) = (hex_val(cur[i + 1]), hex_val(cur[i + 2]))
            {
                let b = (hi << 4) | lo;
                // Check for 2-byte overlong UTF-8 encoding of ASCII `/` (0x2F), `\` (0x5C), `.` (0x2E).
                if (b == 0xc0 || b == 0xc1)
                    && i + 5 < cur.len()
                    && cur[i + 3] == b'%'
                    && let (Some(hi2), Some(lo2)) = (hex_val(cur[i + 4]), hex_val(cur[i + 5]))
                {
                    let b2 = (hi2 << 4) | lo2;
                    if (b2 & 0xc0) == 0x80 {
                        let cp = ((b as u32 & 0x1f) << 6) | (b2 as u32 & 0x3f);
                        if cp == b'/' as u32 || cp == b'\\' as u32 || cp == b'.' as u32 {
                            had_overlong_utf8 = true;
                            had_encoded_path_char = true;
                            next.push(cp as u8);
                            changed = true;
                            i += 6;
                            continue;
                        }
                    }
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
        cur = next;
        if !changed {
            break;
        }
    }

    // Also catch raw overlong UTF-8 bytes in `cur` (0xC0 0xAF / 0xC0 0xAE / 0xC1 0x9C).
    let mut cleaned = Vec::with_capacity(cur.len());
    let mut i = 0;
    while i < cur.len() {
        if cur[i] == 0 {
            had_nul = true;
            break;
        }
        if (cur[i] == 0xc0 || cur[i] == 0xc1) && i + 1 < cur.len() && (cur[i + 1] & 0xc0) == 0x80 {
            let cp = ((cur[i] as u32 & 0x1f) << 6) | (cur[i + 1] as u32 & 0x3f);
            if cp == b'/' as u32 || cp == b'\\' as u32 || cp == b'.' as u32 {
                had_overlong_utf8 = true;
                cleaned.push(cp as u8);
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

/// Sensitive path suffixes / substrings (lowercased, `/` separated).
const SENSITIVE_PATHS: &[&[u8]] = &[
    b"/etc/passwd",
    b"/etc/shadow",
    b"/etc/hosts",
    b"/etc/group",
    b"/etc/issue",
    b"/etc/crontab",
    b"/etc/ssh/",
    b"/proc/self/environ",
    b"/proc/self/cmdline",
    b"/proc/self/maps",
    b"/proc/self/fd/",
    b"/proc/version",
    b"/windows/win.ini",
    b"/winnt/win.ini",
    b"/windows/system32/",
    b"/boot.ini",
    b"/inetpub/wwwroot/",
    b"/.git/config",
    b"/.git/head",
    b"/.ssh/id_rsa",
    b"/.ssh/authorized_keys",
    b"/web-inf/web.xml",
    b"/meta-inf/",
    b"/wp-config.php",
];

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
    b"web-inf/web.xml",
    b"wp-config.php",
    b".env",
    b".htaccess",
    b".htpasswd",
];

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn ends_with_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack[haystack.len() - needle.len()..].eq_ignore_ascii_case(needle)
}

fn is_windows_drive(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

/// Detect path traversal or sensitive file access in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    if input.len() > MAX_INPUT_BYTES {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "path.over_budget",
            context: "path",
            span: 0..input.len(),
        });
    }
    let profile = ByteProfile::of(input);
    if !maybe_matches(&profile) {
        return None;
    }

    let norm = normalize(input);
    let path = &norm.bytes;

    // Strip query string / fragment if input looks like a URL path (not containing traversal after `?`).
    let mut stack: Vec<&[u8]> = Vec::new();
    let mut escape_depth = 0usize;
    let mut parent_segments = 0usize;
    let mut seg_count = 0usize;

    for seg in path.split(|&b| b == b'/') {
        seg_count += 1;
        if seg_count > MAX_SEGMENTS {
            return Some(Finding {
                tier: Tier::Medium,
                construct: "path.over_budget",
                context: "path",
                span: 0..input.len(),
            });
        }
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            parent_segments += 1;
            if stack.pop().is_none() {
                escape_depth += 1;
            }
        } else {
            stack.push(seg);
        }
    }

    // Reconstruct canonical lowercased path from remaining stack segments.
    let mut canon = Vec::with_capacity(path.len());
    for (idx, seg) in stack.iter().enumerate() {
        if idx > 0 {
            canon.push(b'/');
        }
        for &b in *seg {
            canon.push(b.to_ascii_lowercase());
        }
    }
    let mut abs_canon = Vec::with_capacity(canon.len() + 1);
    abs_canon.push(b'/');
    abs_canon.extend_from_slice(&canon);

    let hits_sensitive = SENSITIVE_PATHS.iter().any(|p| contains_ci(&abs_canon, p))
        || SENSITIVE_TAIL_FILES.iter().any(|f| {
            ends_with_ci(&canon, f)
                && (canon.len() == f.len() || canon.get(canon.len() - f.len() - 1) == Some(&b'/'))
        });

    if norm.had_overlong_utf8 && (parent_segments > 0 || hits_sensitive) {
        return Some(Finding {
            tier: Tier::High,
            construct: "path.overlong_encoding",
            context: "path",
            span: 0..input.len(),
        });
    }

    if escape_depth > 0 && hits_sensitive {
        return Some(Finding {
            tier: Tier::High,
            construct: "path.traversal_sensitive",
            context: "path",
            span: 0..input.len(),
        });
    }

    // Direct absolute/drive/UNC sensitive system file path (e.g. `/etc/passwd`, `C:\Windows\win.ini`).
    let is_abs_or_drive = path.starts_with(b"/") || is_windows_drive(path);
    if hits_sensitive
        && (is_abs_or_drive || parent_segments > 0 || norm.had_nul || norm.had_encoded_path_char)
    {
        return Some(Finding {
            tier: Tier::High,
            construct: "path.sensitive_file",
            context: "path",
            span: 0..input.len(),
        });
    }

    // Root-escaping traversal without a known sensitive filename.
    if escape_depth >= 2
        || (escape_depth >= 1 && (norm.had_encoded_path_char || norm.had_backslash || norm.had_nul))
    {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "path.traversal",
            context: "path",
            span: 0..input.len(),
        });
    }

    // Deep relative `../..` even inside a path (e.g. `a/b/../../../c` -> escape_depth 1, parent_segments >= 3).
    if parent_segments >= 3 && escape_depth >= 1 {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "path.traversal",
            context: "path",
            span: 0..input.len(),
        });
    }

    // Single unencoded `../foo` — low confidence (could be a benign relative URL).
    if escape_depth == 1 {
        return Some(Finding {
            tier: Tier::Low,
            construct: "path.relative_parent",
            context: "path",
            span: 0..input.len(),
        });
    }

    None
}
