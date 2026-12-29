//! Path traversal and sensitive file access: normalises percent-encoding
//! (including double-encoding and overlong UTF-8 sequences), both `/` and `\`
//! separators, and NUL truncation, then checks root escapes and sensitive
//! target paths.

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;
const MAX_SEGMENTS: usize = 4096;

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

/// Decode up to two rounds of `%XX` / `%uXXXX` (handling overlong UTF-8,
/// IIS malformed overlong `%c0%2e`/`%c1%1c`, 3-byte `%e0%80%af`, and Unicode
/// confusable slash/dot encodings) and truncate at NUL.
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
            // IIS nibble-overflow encoding `%bg%qf` -> `/`.
            if cur[i] == b'%' && i + 5 < cur.len() && cur[i..i + 6].eq_ignore_ascii_case(b"%bg%qf")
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
                if b == 0xc0 && i + 3 < cur.len() && (cur[i + 3] == b'.' || cur[i + 3] == b'/') {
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
        cur = next;
        if !changed {
            break;
        }
    }

    // Also catch raw overlong UTF-8 bytes and Unicode confusable slashes/dots in `cur`.
    let mut cleaned = Vec::with_capacity(cur.len());
    let mut i = 0;
    while i < cur.len() {
        if cur[i] == 0 {
            had_nul = true;
            break;
        }
        // Raw 3-byte overlong (`0xE0 0x80 0xAF`/`0xAE`) and Unicode confusables:
        // U+2215 (E2 88 95 `/`), U+2216 (E2 88 96 `\`), U+FF0F (EF BC 8F `/`),
        // U+FF3C (EF BC BC `\`), U+FF0E (EF BC 8E `.`).
        if i + 2 < cur.len() {
            let tri = [cur[i], cur[i + 1], cur[i + 2]];
            let mapped = match tri {
                [0xe2, 0x88, 0x95] | [0xef, 0xbc, 0x8f] => Some(b'/'),
                [0xe2, 0x88, 0x96] | [0xef, 0xbc, 0xbc] => {
                    had_backslash = true;
                    Some(b'/')
                }
                [0xef, 0xbc, 0x8e] => Some(b'.'),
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

/// Sensitive path suffixes / substrings (lowercased, `/` separated).
const SENSITIVE_PATHS: &[&[u8]] = &[
    b"/etc/passwd",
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
    b"/var/log/",
    b"/var/cron/",
    b"/usr/local/etc/",
    b"/usr/apache/conf/",
    b"/usr/local/php",
    b"/proc/self/environ",
    b"/proc/self/cmdline",
    b"/proc/self/maps",
    b"/proc/self/fd/",
    b"/proc/version",
    b"/dev/cmdb/sslvpn_websession",
    b"/windows/win.ini",
    b"/winnt/win.ini",
    b"/windows/system32/",
    b"/boot.ini",
    b"/inetpub/wwwroot/",
    b"/.git/config",
    b"/.git/head",
    b"/.svn/",
    b"/.ssh/id_rsa",
    b"/.ssh/authorized_keys",
    b"/web-inf/web.xml",
    b"/meta-inf/",
    b"/wp-config.php",
    b"/vpns/cfg/smb.conf",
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

/// Check for PHP / archive LFI stream wrappers (`php://filter/...`, `phar://`, `expect://`).
fn has_lfi_wrapper(bytes: &[u8]) -> bool {
    const WRAPPERS: &[&[u8]] = &[
        b"php://filter",
        b"php://input",
        b"php://fd",
        b"php://memory",
        b"php://temp",
        b"phar://",
        b"expect://",
        b"zip://",
        b"compress.zlib://",
    ];
    WRAPPERS.iter().any(|w| contains_ci(bytes, w))
}

/// Detect path traversal or sensitive file access in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    if !maybe_matches(&profile) {
        return None;
    }
    let slice = &input[..input.len().min(MAX_SCAN_BYTES)];
    let norm = normalize(slice);
    let path = &norm.bytes;

    if has_lfi_wrapper(path) {
        return Some(Finding {
            tier: Tier::High,
            construct: "path.lfi_wrapper",
            context: "path",
            span: 0..slice.len(),
        });
    }

    let mut stack: Vec<&[u8]> = Vec::new();
    let mut escape_depth = 0usize;
    let mut parent_segments = 0usize;
    let mut had_path_param_traversal = false;
    let mut had_stripped_traversal = false;
    let mut non_empty_segs = 0usize;

    let has_slash = path.contains(&b'/');
    for raw_seg in path.split(|&b| b == b'/') {
        if raw_seg.is_empty() || raw_seg == b"." {
            continue;
        }
        non_empty_segs += 1;
        if non_empty_segs > MAX_SEGMENTS {
            if parent_segments > 0 {
                return Some(Finding {
                    tier: Tier::Medium,
                    construct: "path.over_budget",
                    context: "path",
                    span: 0..slice.len(),
                });
            }
            break;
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
            stack.push(raw_seg);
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
        .any(|ext| ends_with_ci(&canon, ext));
    let has_dotenv_variant = stack.iter().any(|seg| {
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
        || (!is_static_webjar_asset && SENSITIVE_PATHS.iter().any(|p| contains_ci(&abs_canon, p)))
        || SENSITIVE_TAIL_FILES.iter().any(|f| {
            ends_with_ci(&canon, f)
                && (canon.len() == f.len() || canon.get(canon.len() - f.len() - 1) == Some(&b'/'))
        });
    let hits_sensitive_ext = parent_segments > 0
        && SENSITIVE_TRAVERSAL_EXTS
            .iter()
            .any(|ext| ends_with_ci(&canon, ext));

    if norm.had_overlong_utf8 && (parent_segments > 0 || hits_sensitive) {
        return Some(Finding {
            tier: Tier::High,
            construct: "path.overlong_encoding",
            context: "path",
            span: 0..slice.len(),
        });
    }

    if (escape_depth > 0 || parent_segments > 0) && (hits_sensitive || hits_sensitive_ext) {
        return Some(Finding {
            tier: Tier::High,
            construct: "path.traversal_sensitive",
            context: "path",
            span: 0..slice.len(),
        });
    }

    // Tomcat matrix-parameter traversal `..;/` or doubled `....//` is an explicit evasion.
    if had_path_param_traversal || had_stripped_traversal {
        return Some(Finding {
            tier: Tier::High,
            construct: "path.traversal",
            context: "path",
            span: 0..slice.len(),
        });
    }

    // Direct absolute/drive/UNC sensitive system file path (e.g. `/etc/passwd`, `C:\Windows\win.ini`).
    // Also detect embedded high-signal Unix targets (`/etc/passwd`, `/etc/shadow`, `/proc/self/`)
    // inside structured wrappers like `arn:aws-debug:file:::/etc/passwd` or `#+INCLUDE: "/etc/passwd"`.
    let is_abs_or_drive = path.starts_with(b"/") || is_windows_drive(path);
    let embedded_unix_target = contains_ci(&abs_canon, b"/etc/passwd")
        || contains_ci(&abs_canon, b"/etc/shadow")
        || contains_ci(&abs_canon, b"/proc/self/environ")
        || contains_ci(&abs_canon, b"/proc/self/cmdline");
    if hits_sensitive
        && (is_abs_or_drive
            || parent_segments > 0
            || norm.had_nul
            || norm.had_encoded_path_char
            || embedded_unix_target
            || contains_ci(&canon, b"web-inf/web.xml"))
    {
        return Some(Finding {
            tier: Tier::High,
            construct: "path.sensitive_file",
            context: "path",
            span: 0..slice.len(),
        });
    }

    // Root-escaping traversal without a known sensitive filename.
    if escape_depth >= 2
        || (escape_depth >= 1 && (norm.had_encoded_path_char || norm.had_backslash || norm.had_nul))
        || (parent_segments >= 1 && norm.had_encoded_path_char)
    {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "path.traversal",
            context: "path",
            span: 0..slice.len(),
        });
    }

    // Deep relative `../..` even inside a path (e.g. `a/b/../../../c` -> escape_depth 1, parent_segments >= 3).
    if parent_segments >= 3 && escape_depth >= 1 {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "path.traversal",
            context: "path",
            span: 0..slice.len(),
        });
    }

    // Single unencoded `../foo` — low confidence (could be a benign relative URL).
    if escape_depth == 1 {
        return Some(Finding {
            tier: Tier::Low,
            construct: "path.relative_parent",
            context: "path",
            span: 0..slice.len(),
        });
    }

    None
}
