//! JSON string escapes: text is scanned as the application will read it, and
//! what is found is mapped back to the bytes sent.

/// Unescape JSON string escape sequences (`\uXXXX` including UTF-16 surrogate
/// pairs, `\/`, `\"`, `\\`, `\n`, `\r`, `\t`, `\b`, `\f`) and return
/// `(unescaped, byte_map)` where `byte_map[u_idx]` is the starting raw byte
/// index in `raw` for `unescaped.as_bytes()[u_idx]` and
/// `byte_map[unescaped.len()] == raw.len()`.
pub(super) fn unescape_json_with_map(raw: &str) -> (String, Vec<usize>) {
    fn parse_hex4(bytes: &[u8]) -> Option<u16> {
        if bytes.len() < 4 {
            return None;
        }
        let s = std::str::from_utf8(&bytes[..4]).ok()?;
        u16::from_str_radix(s, 16).ok()
    }

    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut map = Vec::with_capacity(raw.len() + 1);
    let mut i = 0usize;
    let mut utf8_buf = [0u8; 4];

    while i < bytes.len() {
        let start = i;
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let decoded: Option<(char, usize)> = match bytes[i + 1] {
                b'"' => Some(('"', 2)),
                b'\\' => Some(('\\', 2)),
                b'/' => Some(('/', 2)),
                b'b' => Some(('\u{0008}', 2)),
                b'f' => Some(('\u{000C}', 2)),
                b'n' => Some(('\n', 2)),
                b'r' => Some(('\r', 2)),
                b't' => Some(('\t', 2)),
                b'u' => parse_hex4(&bytes[i + 2..]).and_then(|u1| {
                    if (0xD800..=0xDBFF).contains(&u1)
                        && i + 12 <= bytes.len()
                        && bytes[i + 6] == b'\\'
                        && bytes[i + 7] == b'u'
                        && let Some(u2) = parse_hex4(&bytes[i + 8..])
                        && (0xDC00..=0xDFFF).contains(&u2)
                    {
                        let cp = 0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                        return char::from_u32(cp).map(|c| (c, 12));
                    }
                    char::from_u32(u1 as u32).map(|c| (c, 6))
                }),
                _ => None,
            };
            if let Some((ch, consumed)) = decoded {
                let encoded = ch.encode_utf8(&mut utf8_buf);
                out.push_str(encoded);
                for _ in 0..encoded.len() {
                    map.push(start);
                }
                i += consumed;
                continue;
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        let len = ch.len_utf8();
        out.push(ch);
        for _ in 0..len {
            map.push(start);
        }
        i += len;
    }
    map.push(raw.len());
    (out, map)
}

/// If `s` ends with an incomplete JSON escape (`\`, `\uXXX`, or a lone UTF-16
/// high surrogate `\uD800..\uDBFF` awaiting its low surrogate), return the byte
/// offset before that escape so streaming chunks never split an escape sequence.
pub(super) fn trailing_incomplete_json_escape(s: &str) -> usize {
    let bytes = s.as_bytes();
    let window_start = s.len().saturating_sub(12);
    let mut best = s.len();
    for pos in window_start..bytes.len() {
        if bytes[pos] != b'\\' {
            continue;
        }
        let mut preceding_bs = 0usize;
        let mut k = pos;
        while k > 0 && bytes[k - 1] == b'\\' {
            preceding_bs += 1;
            k -= 1;
        }
        if preceding_bs % 2 == 1 {
            continue;
        }
        let tail = &bytes[pos..];
        let incomplete = if tail.len() == 1 {
            true
        } else if tail[1] == b'u' {
            let hex = &tail[2..];
            if hex.len() < 4 {
                hex.iter().all(u8::is_ascii_hexdigit)
            } else if hex[..4].iter().all(u8::is_ascii_hexdigit)
                && let Ok(hs) = std::str::from_utf8(&hex[..4])
                && let Ok(u1) = u16::from_str_radix(hs, 16)
                && (0xD800..=0xDBFF).contains(&u1)
            {
                let after = &hex[4..];
                after.is_empty()
                    || after == b"\\"
                    || (after.len() >= 2
                        && after[0] == b'\\'
                        && after[1] == b'u'
                        && after.len() < 6
                        && after[2..].iter().all(u8::is_ascii_hexdigit))
            } else {
                false
            }
        } else {
            false
        };
        if incomplete {
            best = best.min(pos);
        }
    }
    best
}
