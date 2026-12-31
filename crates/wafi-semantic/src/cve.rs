//! Product and CVE payloads the grammar-level detectors miss (#117):
//! Apache Shiro `rememberMe` cookies encrypted with a published default key
//! (CVE-2016-4437), Hessian calls carrying gadget classes, and JDBC URLs
//! whose driver options load classes, run scripts or read local files.

use crate::deser::stream_has_java_gadget;
use crate::profile::{ByteClass, ByteProfile, find_ci};
use crate::{Finding, Tier};

/// Bytes of a value read for one JDBC URL or a Hessian stream.
const MAX_JDBC_URL: usize = 2048;
const MAX_HESSIAN: usize = 64 * 1024;
const MAX_JDBC_URLS: usize = 8;

/// Keys published for Shiro's `rememberMe` (the first is the one Shiro
/// shipped with before 1.2.5).
const SHIRO_KEYS: &[&str] = &[
    "kPH+bIxk5D2deZiIxcaaaA==",
    "2AvVhdsgUs0FSA3SDFAdag==",
    "3AvVhmFLUs0KTA3Kprsdag==",
    "4AvVhmFLUs0KTA3Kprsdag==",
    "0AvVhmFLUs0KTA3Kprsdag==",
    "Z3VucwAAAAAAAAAAAAAAAA==",
    "fCq+/xW488hMTCD+cmJ3aQ==",
    "1QWLxg+NYmxraMoxAXu/Iw==",
    "2itfW92XazYRi5ltW0M2yA==",
    "r0e3c16IdVkouZgk1TKVMg==",
    "5RC7uBZLkByfFfJm22q/Zw==",
];

/// Whether [`detect`] can find something in a value of this shape.
pub(crate) fn maybe_matches(profile: &ByteProfile) -> bool {
    // Hessian.
    (profile.len >= 16 && profile.has(ByteClass::Nul))
        // JDBC URL with a driver option.
        || (profile.len >= 16
            && profile.has(ByteClass::Colon)
            && profile.has_any(ByteClass::Equals as u32 | ByteClass::Slash as u32))
        // Base64 of an IV and ciphertext.
        || (profile.len >= 64 && profile.has(ByteClass::Upper) && profile.has(ByteClass::Lower))
}

pub(crate) fn detect(slice: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if profile.has(ByteClass::Nul)
        && let Some(f) = hessian(slice)
    {
        return Some(f);
    }
    if profile.has(ByteClass::Colon)
        && let Some(f) = jdbc_url(slice)
    {
        return Some(f);
    }
    if profile.has(ByteClass::Upper) && profile.has(ByteClass::Lower) {
        return shiro_remember_me(slice);
    }
    None
}

fn finding(construct: &'static str, span: std::ops::Range<usize>) -> Finding {
    Finding {
        tier: Tier::High,
        construct,
        context: "value",
        span,
    }
}

/// A Hessian call, reply or typed map naming a gadget class.
fn hessian(slice: &[u8]) -> Option<Finding> {
    let starts = [&b"c\x01\x00"[..], b"c\x02\x00", b"H\x02\x00", b"Mt\x00"];
    if !starts.iter().any(|s| slice.starts_with(s)) {
        return None;
    }
    let body = &slice[..slice.len().min(MAX_HESSIAN)];
    let gadget = stream_has_java_gadget(body)
        || [
            &b"org.apache.xbean.naming"[..],
            b"com.caucho.naming",
            b"com.rometools.rome.feed",
            b"com.sun.syndication.feed",
            b"sun.swing.SwingLazyValue",
            b"javax.swing.UIDefaults",
        ]
        .iter()
        .any(|n| find_ci(body, n).is_some());
    gadget.then(|| finding("deser.hessian_gadget", 0..body.len()))
}

/// Whether `url` (from `jdbc:` on) has a driver option that runs code or
/// reads files. Options count only where a URL takes them, after `?`, `&`,
/// `;`, `,`, `(` or `:`.
fn jdbc_options_are_dangerous(url: &[u8]) -> bool {
    if url.len() >= 14 && url[..14].eq_ignore_ascii_case(b"jdbc:jcr:jndi:") {
        return true;
    }
    let option = |i: usize| -> Option<(&[u8], &[u8])> {
        let rest = &url[i + 1..];
        let eq = rest.iter().take(64).position(|&b| b == b'=')?;
        Some((rest[..eq].trim_ascii(), rest[eq + 1..].trim_ascii_start()))
    };
    let starts = |v: &[u8], p: &[u8]| v.len() >= p.len() && v[..p.len()].eq_ignore_ascii_case(p);
    let on = |v: &[u8]| starts(v, b"true") || starts(v, b"yes");
    for (i, &b) in url.iter().enumerate() {
        if !matches!(b, b'?' | b'&' | b';' | b',' | b'(' | b':') {
            continue;
        }
        let Some((name, value)) = option(i) else {
            continue;
        };
        let name_is = |n: &[u8]| name.eq_ignore_ascii_case(n);
        let value_window = &value[..value.len().min(256)];
        let dangerous = ((name_is(b"autoDeserialize")
            || name_is(b"allowLoadLocalInfile")
            || name_is(b"allowUrlInLocalInfile")
            || name_is(b"allowLocalInfile")
            || name_is(b"startMaster"))
            && on(value))
            || (name_is(b"queryInterceptors") || name_is(b"statementInterceptors"))
                && find_ci(value_window, b"ServerStatusDiffInterceptor").is_some()
            || name_is(b"socketFactoryArg")
            || name_is(b"sslfactoryarg")
            || name_is(b"loggerFile")
            || name_is(b"clientRerouteServerListJNDIName")
            || ((name_is(b"socketFactory") || name_is(b"sslfactory"))
                && starts(value, b"org.springframework."))
            || (name_is(b"INIT")
                && (starts(value, b"RUNSCRIPT")
                    || (starts(value, b"CREATE")
                        && (find_ci(value_window, b"ALIAS").is_some()
                            || find_ci(value_window, b"TRIGGER").is_some()))));
        if dangerous {
            return true;
        }
    }
    false
}

fn jdbc_url(slice: &[u8]) -> Option<Finding> {
    let mut at = 0;
    for _ in 0..MAX_JDBC_URLS {
        let start = at + find_ci(&slice[at..], b"jdbc:")?;
        let window = &slice[start..slice.len().min(start + MAX_JDBC_URL)];
        let end = window
            .iter()
            .position(|&b| matches!(b, b'\r' | b'\n' | b'<' | b'"'))
            .unwrap_or(window.len());
        if jdbc_options_are_dangerous(&window[..end]) {
            return Some(finding("deser.jdbc_url_gadget", start..start + end));
        }
        at = start + 5;
    }
    None
}

const fn base64_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// A whole value that is Base64 of an IV and ciphertext whose first block,
/// under a published Shiro key, starts a Java serialization stream.
fn shiro_remember_me(slice: &[u8]) -> Option<Finding> {
    let value = slice.trim_ascii();
    if value.len() < 64 || value.len() % 4 != 0 {
        return None;
    }
    let pad = value.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 || (value.len() / 4 * 3 - pad) % 16 != 0 {
        return None;
    }
    if value[..value.len() - pad]
        .iter()
        .any(|&b| base64_value(b).is_none())
    {
        return None;
    }
    // The IV and the first ciphertext block: 32 bytes, 44 characters.
    let mut head = [0u8; 33];
    for (i, quad) in value[..44].as_chunks::<4>().0.iter().enumerate() {
        let mut bits = 0u32;
        for &b in quad {
            bits = (bits << 6) | u32::from(base64_value(b)?);
        }
        head[i * 3..i * 3 + 3].copy_from_slice(&bits.to_be_bytes()[1..]);
    }
    let iv: [u8; 16] = head[..16].try_into().ok()?;
    let block: [u8; 16] = head[16..32].try_into().ok()?;
    SHIRO_ROUND_KEYS
        .iter()
        .any(|keys| {
            let plain = aes::decrypt_block(keys, block);
            // AC ED 00 05: the serialization magic and version.
            (0..4).all(|i| plain[i] ^ iv[i] == [0xac, 0xed, 0x00, 0x05][i])
        })
        .then(|| finding("deser.shiro_remember_me", 0..slice.len()))
}

const SHIRO_ROUND_KEYS: [[[u8; 16]; 11]; SHIRO_KEYS.len()] = {
    let mut out = [[[0; 16]; 11]; SHIRO_KEYS.len()];
    let mut i = 0;
    while i < SHIRO_KEYS.len() {
        out[i] = aes::expand_key(key_bytes(SHIRO_KEYS[i]));
        i += 1;
    }
    out
};

/// The 16 bytes of a key written as 24 characters of Base64.
const fn key_bytes(key: &str) -> [u8; 16] {
    let text = key.as_bytes();
    assert!(text.len() == 24);
    let mut out = [0; 16];
    let (mut bits, mut have, mut n, mut i) = (0u32, 0, 0, 0);
    while n < 16 {
        let v = match base64_value(text[i]) {
            Some(v) => v,
            None => panic!("a key is not Base64"),
        };
        bits = (bits << 6) | v as u32;
        have += 6;
        if have >= 8 {
            have -= 8;
            out[n] = (bits >> have) as u8;
            n += 1;
        }
        i += 1;
    }
    out
}

/// AES-128 decryption of one block, for trying published keys on a cookie
/// (FIPS 197). Not for secrets: its table lookups are not constant-time.
mod aes {
    const SBOX: [u8; 256] = sbox();
    const INV_SBOX: [u8; 256] = {
        let mut inv = [0; 256];
        let mut i = 0;
        while i < 256 {
            inv[SBOX[i] as usize] = i as u8;
            i += 1;
        }
        inv
    };
    const MUL9: [u8; 256] = times(9);
    const MUL11: [u8; 256] = times(11);
    const MUL13: [u8; 256] = times(13);
    const MUL14: [u8; 256] = times(14);

    const fn xtime(a: u8) -> u8 {
        (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
    }

    const fn times(k: u8) -> [u8; 256] {
        let mut out = [0; 256];
        let mut i = 0;
        while i < 256 {
            let (mut a, mut b, mut p) = (i as u8, k, 0);
            while b != 0 {
                if b & 1 != 0 {
                    p ^= a;
                }
                a = xtime(a);
                b >>= 1;
            }
            out[i] = p;
            i += 1;
        }
        out
    }

    /// The S-box: each byte's inverse in GF(2^8), then the affine map. `p`
    /// runs over the powers of 3 and `q` over their inverses.
    const fn sbox() -> [u8; 256] {
        let mut s = [0; 256];
        let (mut p, mut q) = (1u8, 1u8);
        loop {
            p ^= xtime(p);
            q ^= q << 1;
            q ^= q << 2;
            q ^= q << 4;
            if q & 0x80 != 0 {
                q ^= 0x09;
            }
            s[p as usize] = q
                ^ q.rotate_left(1)
                ^ q.rotate_left(2)
                ^ q.rotate_left(3)
                ^ q.rotate_left(4)
                ^ 0x63;
            if p == 1 {
                break;
            }
        }
        s[0] = 0x63;
        s
    }

    pub(super) const fn expand_key(key: [u8; 16]) -> [[u8; 16]; 11] {
        let mut keys = [[0; 16]; 11];
        keys[0] = key;
        let mut rcon = 1u8;
        let mut r = 1;
        while r < 11 {
            let prev = keys[r - 1];
            let mut word = [
                SBOX[prev[13] as usize] ^ rcon,
                SBOX[prev[14] as usize],
                SBOX[prev[15] as usize],
                SBOX[prev[12] as usize],
            ];
            let mut i = 0;
            while i < 16 {
                word[i % 4] ^= prev[i];
                keys[r][i] = word[i % 4];
                i += 1;
            }
            rcon = xtime(rcon);
            r += 1;
        }
        keys
    }

    pub(super) fn decrypt_block(keys: &[[u8; 16]; 11], block: [u8; 16]) -> [u8; 16] {
        let mut s = block;
        add(&mut s, &keys[10]);
        for round in (0..10).rev() {
            // InvShiftRows and InvSubBytes; the state is column-major.
            let t = s;
            for (i, b) in s.iter_mut().enumerate() {
                *b = INV_SBOX[t[(i + 16 - 4 * (i % 4)) % 16] as usize];
            }
            add(&mut s, &keys[round]);
            if round > 0 {
                for column in s.as_chunks_mut::<4>().0 {
                    let [a, b, c, d] =
                        [column[0], column[1], column[2], column[3]].map(usize::from);
                    column[0] = MUL14[a] ^ MUL11[b] ^ MUL13[c] ^ MUL9[d];
                    column[1] = MUL9[a] ^ MUL14[b] ^ MUL11[c] ^ MUL13[d];
                    column[2] = MUL13[a] ^ MUL9[b] ^ MUL14[c] ^ MUL11[d];
                    column[3] = MUL11[a] ^ MUL13[b] ^ MUL9[c] ^ MUL14[d];
                }
            }
        }
        s
    }

    fn add(s: &mut [u8; 16], key: &[u8; 16]) {
        for (b, k) in s.iter_mut().zip(key) {
            *b ^= k;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// FIPS 197, appendix C.1.
        #[test]
        fn decrypts_the_fips_example() {
            let key = std::array::from_fn(|i| i as u8);
            let cipher = 0x69c4e0d86a7b0430d8cdb78070b4c55au128.to_be_bytes();
            let plain = 0x00112233445566778899aabbccddeeffu128.to_be_bytes();
            assert_eq!(decrypt_block(&expand_key(key), cipher), plain);
        }
    }
}
