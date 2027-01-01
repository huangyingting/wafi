//! A part's value as its `Content-Transfer-Encoding`: Base64 (and the
//! variants backends accept) and quoted-printable.

/// A part's value as its `Content-Transfer-Encoding` (quoted-printable or
/// base64) decodes it, returning distinct non-empty decoded views that differ
/// from `value`.
pub(super) fn transfer_decoded(headers: &[(Vec<u8>, Vec<u8>)], value: &[u8]) -> Vec<Vec<u8>> {
    let Some(hdr) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(b"content-transfer-encoding"))
    else {
        return Vec::new();
    };
    let encoding = hdr.1.trim_ascii().to_ascii_lowercase();
    let mut views = Vec::new();
    let mut push_unique = |decoded: Vec<u8>| {
        if !decoded.is_empty() && decoded != value && !views.contains(&decoded) {
            views.push(decoded);
        }
    };
    match encoding.as_slice() {
        b"quoted-printable" => push_unique(quoted_printable(value)),
        b"base64" => {
            let has_pad = value.contains(&b'=');
            let has_nl = value.contains(&b'\n');
            let has_url_chars = value.contains(&b'-') || value.contains(&b'_');
            let alphabets: &[bool] = if has_url_chars {
                &[false, true]
            } else {
                &[false]
            };
            for &url_safe in alphabets {
                if let Some(v) = lenient_base64(value, url_safe) {
                    push_unique(v);
                }
                if has_pad {
                    // Node.js `Buffer.from(..., 'base64')` and Perl
                    // `MIME::Base64::decode_base64` stop at the first `=`.
                    if let Some(v) = base64_stop_at_pad(value, url_safe) {
                        push_unique(v);
                    }
                    // PHP non-strict `base64_decode` ignores all `=` bytes and
                    // continues decoding subsequent Base64 characters.
                    if let Some(v) = base64_skip_padding(value, url_safe) {
                        push_unique(v);
                    }
                    // Streaming decoders (GNU `base64 -d`, OpenSSL
                    // `EVP_DecodeUpdate`) flush on padding and continue
                    // decoding concatenated Base64 blocks.
                    if let Some(v) = base64_concatenated(value, url_safe) {
                        push_unique(v);
                    }
                    // OpenSSL `EVP_DecodeBlock` / `openssl base64 -d -A`
                    // (`BIO_FLAGS_BASE64_NO_NL`) reads raw 1024-byte chunks,
                    // decodes `=` as sextet `0`, ignores trailing `len % 4`
                    // bytes on the final chunk, and trims trailing `=` on the
                    // last complete quantum of each 1024-byte chunk.
                    if let Some(v) = base64_pad_as_zero_chunked(value, url_safe) {
                        push_unique(v);
                    }
                    if let Some(v) = base64_pad_as_zero(value, url_safe) {
                        push_unique(v);
                    }
                }
                if has_nl {
                    // Exact OpenSSL MIME mode (`BIO_f_base64` / `openssl base64 -d`):
                    // runs OpenSSL's `b64_read` + `EVP_DecodeUpdate`/`EVP_DecodeFinal`
                    // state machine (1024-byte `tmp` buffer, `'-'` `B64_EOF`, blank-line
                    // `start` exit, `>= 1024`-byte line remainder handling).
                    if !url_safe {
                        if let Some(v) = openssl_mime_base64(value) {
                            push_unique(v);
                        }
                    }
                    // Valid-line fallback for URL-safe or mid-stream-skipping
                    // line-oriented MIME Base64 decoders.
                    if let Some(v) = base64_valid_lines(value, url_safe) {
                        push_unique(v);
                    }
                }
            }
        }
        _ => {}
    }
    views
}

fn b64_val(b: u8, url_safe: bool) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        b'-' if url_safe => Some(62),
        b'_' if url_safe => Some(63),
        _ => None,
    }
}

/// Lenient MIME Base64 decoding (RFC 2045 §6.8 + unpadded inputs): ignores
/// non-alphabet bytes, ignores stray `=` characters that do not form a valid
/// end-of-quantum padding terminator (matching Python `binascii.a2b_base64`),
/// accepts missing `=` padding, and ignores non-zero unused trailing bits.
fn lenient_base64(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let mut q = [0u8; 4];
    let mut q_len = 0usize;
    let mut i = 0;
    while i < value.len() {
        let b = value[i];
        i += 1;
        if b == b'=' {
            match q_len {
                3 => {
                    out.push((q[0] << 2) | (q[1] >> 4));
                    out.push((q[1] << 4) | (q[2] >> 2));
                    q_len = 0;
                    break;
                }
                2 => {
                    // Stop only if a second `=` arrives before the next Base64
                    // alphabet character (matching `binascii.a2b_base64`).
                    let has_second_pad = value[i..].iter().find_map(|&next| {
                        if next == b'=' {
                            Some(true)
                        } else if b64_val(next, url_safe).is_some() {
                            Some(false)
                        } else {
                            None
                        }
                    });
                    if has_second_pad == Some(true) {
                        out.push((q[0] << 2) | (q[1] >> 4));
                        q_len = 0;
                        break;
                    }
                }
                _ => {}
            }
            continue;
        }
        if let Some(v) = b64_val(b, url_safe) {
            q[q_len] = v;
            q_len += 1;
            if q_len == 4 {
                out.push((q[0] << 2) | (q[1] >> 4));
                out.push((q[1] << 4) | (q[2] >> 2));
                out.push((q[2] << 6) | q[3]);
                q_len = 0;
            }
        }
    }
    match q_len {
        2 => out.push((q[0] << 2) | (q[1] >> 4)),
        3 => {
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
        }
        _ => {}
    }
    (!out.is_empty()).then_some(out)
}

/// Node.js `Buffer.from(..., 'base64')` / Perl `MIME::Base64::decode_base64`
/// view: terminates immediately upon encountering any `=` character regardless
/// of quantum alignment.
fn base64_stop_at_pad(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let mut q = [0u8; 4];
    let mut q_len = 0usize;
    for &b in value {
        if b == b'=' {
            break;
        }
        if let Some(v) = b64_val(b, url_safe) {
            q[q_len] = v;
            q_len += 1;
            if q_len == 4 {
                out.push((q[0] << 2) | (q[1] >> 4));
                out.push((q[1] << 4) | (q[2] >> 2));
                out.push((q[2] << 6) | q[3]);
                q_len = 0;
            }
        }
    }
    match q_len {
        2 => out.push((q[0] << 2) | (q[1] >> 4)),
        3 => {
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
        }
        _ => {}
    }
    (!out.is_empty()).then_some(out)
}

/// PHP non-strict `base64_decode` view: ignores all `=` and non-alphabet bytes
/// so mid-stream `=` cannot hide trailing Base64 characters.
fn base64_skip_padding(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let mut q = [0u8; 4];
    let mut q_len = 0usize;
    for &b in value {
        if let Some(v) = b64_val(b, url_safe) {
            q[q_len] = v;
            q_len += 1;
            if q_len == 4 {
                out.push((q[0] << 2) | (q[1] >> 4));
                out.push((q[1] << 4) | (q[2] >> 2));
                out.push((q[2] << 6) | q[3]);
                q_len = 0;
            }
        }
    }
    match q_len {
        2 => out.push((q[0] << 2) | (q[1] >> 4)),
        3 => {
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
        }
        _ => {}
    }
    (!out.is_empty()).then_some(out)
}

/// Concatenated-block streaming Base64 view (GNU `base64 -d`, OpenSSL
/// `EVP_DecodeUpdate`): flushes the partial quantum on `=` padding (including
/// OpenSSL's `q_len == 1` `===` padding block) and resets `q_len` to keep
/// decoding subsequent Base64 blocks.
fn base64_concatenated(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let mut q = [0u8; 4];
    let mut q_len = 0usize;
    let mut i = 0;
    while i < value.len() {
        let b = value[i];
        i += 1;
        if b == b'=' {
            match q_len {
                3 => {
                    out.push((q[0] << 2) | (q[1] >> 4));
                    out.push((q[1] << 4) | (q[2] >> 2));
                    q_len = 0;
                }
                2 => {
                    let mut j = i;
                    let mut second_pad = None;
                    while j < value.len() {
                        if value[j] == b'=' {
                            second_pad = Some(j);
                            break;
                        }
                        if b64_val(value[j], url_safe).is_some() {
                            break;
                        }
                        j += 1;
                    }
                    if let Some(pad_idx) = second_pad {
                        out.push((q[0] << 2) | (q[1] >> 4));
                        q_len = 0;
                        i = pad_idx + 1;
                    }
                }
                1 => {
                    // OpenSSL `EVP_DecodeUpdate` completes a 4-char quantum on
                    // `c===` (`q_len == 1` followed by two more `=` pads) and
                    // continues decoding the next 4-char block cleanly.
                    let mut j = i;
                    let mut pads_seen = 1usize;
                    let mut end_idx = None;
                    while j < value.len() {
                        if value[j] == b'=' {
                            pads_seen += 1;
                            if pads_seen == 3 {
                                end_idx = Some(j);
                                break;
                            }
                        } else if b64_val(value[j], url_safe).is_some() {
                            break;
                        }
                        j += 1;
                    }
                    if let Some(pad_idx) = end_idx {
                        q_len = 0;
                        i = pad_idx + 1;
                    }
                }
                _ => {}
            }
            continue;
        }
        if let Some(v) = b64_val(b, url_safe) {
            q[q_len] = v;
            q_len += 1;
            if q_len == 4 {
                out.push((q[0] << 2) | (q[1] >> 4));
                out.push((q[1] << 4) | (q[2] >> 2));
                out.push((q[2] << 6) | q[3]);
                q_len = 0;
            }
        }
    }
    match q_len {
        2 => out.push((q[0] << 2) | (q[1] >> 4)),
        3 => {
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
        }
        _ => {}
    }
    (!out.is_empty()).then_some(out)
}

/// Exact OpenSSL `BIO_FLAGS_BASE64_NO_NL` (`openssl base64 -d -A` /
/// `EVP_DecodeBlock`) view: processes raw 1024-byte (`B64_BLOCK_SIZE2`)
/// chunks, records trailing `=` trim from the raw 4-byte-aligned chunk
/// (matching `b64_read`), strips leading `SP`/`HTAB` (`B64_WS`) and trailing
/// `SP`/`HTAB`/`CR`/`LF`/`'-'` (`B64_NOT_BASE64`, while `len > 3`), verifies
/// the stripped length is a non-empty multiple of 4, decodes every `=` as
/// sextet `0`, and applies the recorded trailing `=` trim per chunk.
fn base64_pad_as_zero_chunked(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    const B64_BLOCK_SIZE2: usize = 1024;
    let is_leading_ws = |b: u8| matches!(b, b' ' | b'\t');
    let is_trailing_ignorable = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'-');
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    for chunk in value.chunks(B64_BLOCK_SIZE2) {
        let usable = chunk.len() & !3;
        if usable == 0 {
            continue;
        }
        let raw_usable = &chunk[..usable];
        let pad_trim = if raw_usable[usable - 1] == b'=' {
            if usable >= 2 && raw_usable[usable - 2] == b'=' {
                2
            } else {
                1
            }
        } else {
            0
        };
        let mut slice = raw_usable;
        while let Some(&first) = slice.first() {
            if is_leading_ws(first) {
                slice = &slice[1..];
            } else {
                break;
            }
        }
        while slice.len() > 3 && is_trailing_ignorable(slice[slice.len() - 1]) {
            slice = &slice[..slice.len() - 1];
        }
        if slice.is_empty() || !slice.len().is_multiple_of(4) {
            return (!out.is_empty()).then_some(out);
        }
        let start_len = out.len();
        let (quads, _) = slice.as_chunks::<4>();
        for quad in quads {
            let mut q = [0u8; 4];
            for (idx, &b) in quad.iter().enumerate() {
                if b == b'=' {
                    q[idx] = 0;
                } else if let Some(v) = b64_val(b, url_safe) {
                    q[idx] = v;
                } else {
                    return (!out.is_empty()).then_some(out);
                }
            }
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
            out.push((q[2] << 6) | q[3]);
        }
        let emitted = out.len() - start_len;
        out.truncate(out.len() - pad_trim.min(emitted));
    }
    (!out.is_empty()).then_some(out)
}

/// Lenient `EVP_DecodeBlock` view (ignoring whitespace / non-alphabet bytes):
/// decodes every `=` byte inside a 4-character quantum as sextet `0` and trims
/// trailing `=` padding at the end of the final complete quantum.
fn base64_pad_as_zero(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let mut q = [0u8; 4];
    let mut q_pad = [false; 4];
    let mut q_len = 0usize;
    let mut last_q_pad = [false; 4];
    let mut had_full_q = false;
    for &b in value {
        let (v, is_pad) = if b == b'=' {
            (0u8, true)
        } else if let Some(v) = b64_val(b, url_safe) {
            (v, false)
        } else {
            continue;
        };
        q[q_len] = v;
        q_pad[q_len] = is_pad;
        q_len += 1;
        if q_len == 4 {
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
            out.push((q[2] << 6) | q[3]);
            last_q_pad = q_pad;
            had_full_q = true;
            q_len = 0;
        }
    }
    if q_len == 0 && had_full_q {
        if last_q_pad[3] {
            out.pop();
            if last_q_pad[2] {
                out.pop();
            }
        }
    } else {
        match q_len {
            2 => out.push((q[0] << 2) | (q[1] >> 4)),
            3 => {
                out.push((q[0] << 2) | (q[1] >> 4));
                if !q_pad[2] {
                    out.push((q[1] << 4) | (q[2] >> 2));
                }
            }
            _ => {}
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Exact OpenSSL 3.x MIME Base64 decoder (`BIO_f_base64` / `openssl base64 -d`),
/// matching `crypto/evp/bio_b64.c::b64_read` + `crypto/evp/encode.c::EVP_DecodeUpdate`
/// / `EVP_DecodeFinal` byte-for-byte:
/// - 1024-byte (`B64_BLOCK_SIZE2`) `tmp` buffer and `tmp_nl` long-line flag.
/// - `SP`/`HTAB` (`B64_WS`), `CR` (`B64_CR`), `LF` (`B64_EOLN`), and `'-'` (`B64_EOF`).
/// - Blank/whitespace lines exit `start` (`k == 1`), PEM/dash lines return `k == 0`
///   with empty output and stay in `start` until a valid line begins, and once
///   started `'-'` stops decoding (`seof = 0`) and flushes buffered quads.
fn openssl_mime_base64(value: &[u8]) -> Option<Vec<u8>> {
    const B64_BLOCK_SIZE2: usize = 1024;
    const B64_WS: u8 = 0xE0;
    const B64_CR: u8 = 0xF0;
    const B64_EOLN: u8 = 0xF1;
    const B64_EOF: u8 = 0xF2;
    const B64_ERROR: u8 = 0xFF;

    #[inline]
    fn conv_ascii2bin(b: u8) -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 0,
            b' ' | b'\t' => B64_WS,
            b'\r' => B64_CR,
            b'\n' => B64_EOLN,
            b'-' => B64_EOF,
            _ => B64_ERROR,
        }
    }

    #[inline]
    fn is_not_b64(v: u8) -> bool {
        (v | 0x13) == 0xF3
    }

    fn evp_decode_block(d: &[u8], out: &mut Vec<u8>) -> Option<usize> {
        let mut i = 0;
        let mut n = d.len();
        while i < n && conv_ascii2bin(d[i]) == B64_WS {
            i += 1;
        }
        while n > i && is_not_b64(conv_ascii2bin(d[n - 1])) {
            n -= 1;
        }
        let len = n - i;
        if !len.is_multiple_of(4) {
            return None;
        }
        let start = out.len();
        let (quads, _) = d[i..n].as_chunks::<4>();
        for quad in quads {
            let a = conv_ascii2bin(quad[0]);
            let b = conv_ascii2bin(quad[1]);
            let c = conv_ascii2bin(quad[2]);
            let e = conv_ascii2bin(quad[3]);
            if (a | b | c | e) & 0x80 != 0 {
                out.truncate(start);
                return None;
            }
            let l = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (e as u32);
            out.push(((l >> 16) & 0xFF) as u8);
            out.push(((l >> 8) & 0xFF) as u8);
            out.push((l & 0xFF) as u8);
        }
        Some(out.len() - start)
    }

    struct EvpCtx {
        num: usize,
        enc_data: [u8; 64],
    }

    impl EvpCtx {
        fn new() -> Self {
            Self {
                num: 0,
                enc_data: [0u8; 64],
            }
        }
        fn init(&mut self) {
            self.num = 0;
        }
    }

    /// Exact OpenSSL 3.x `crypto/evp/encode.c::EVP_DecodeUpdate` returning
    /// `(rv, written)` so `b64_read` sees OpenSSL's `*outl` (`num`) even when
    /// `rv == -1` after flushing an earlier 64-byte block.
    fn evp_decode_update(ctx: &mut EvpCtx, data: &[u8], out: &mut Vec<u8>) -> (i32, usize) {
        let mut n = ctx.num;
        let mut eof = 0usize;
        let mut seof = -1i32;
        if n > 0 && ctx.enc_data[n - 1] == b'=' {
            eof += 1;
            if n > 1 && ctx.enc_data[n - 2] == b'=' {
                eof += 1;
            }
        }
        if data.is_empty() {
            return (0, 0);
        }
        let out_start = out.len();
        for &b in data {
            let v = conv_ascii2bin(b);
            if v == B64_ERROR {
                ctx.num = n;
                return (-1, out.len() - out_start);
            }
            if b == b'=' {
                eof += 1;
                if eof > 2 {
                    ctx.num = n;
                    return (-1, out.len() - out_start);
                }
            } else if eof > 0 && !is_not_b64(v) {
                ctx.num = n;
                return (-1, out.len() - out_start);
            }
            if v == B64_EOF {
                seof = 0;
                break;
            }
            if !is_not_b64(v) {
                ctx.enc_data[n] = b;
                n += 1;
                if n == 64 {
                    let Some(written) = evp_decode_block(&ctx.enc_data[..64], out) else {
                        ctx.num = n;
                        return (-1, out.len() - out_start);
                    };
                    if eof > written {
                        ctx.num = n;
                        return (-1, out.len() - out_start);
                    }
                    out.truncate(out.len() - eof);
                    n = 0;
                }
            }
        }
        if n > 0 {
            if n.is_multiple_of(4) {
                let Some(written) = evp_decode_block(&ctx.enc_data[..n], out) else {
                    ctx.num = n;
                    return (-1, out.len() - out_start);
                };
                if eof > written {
                    ctx.num = n;
                    return (-1, out.len() - out_start);
                }
                out.truncate(out.len() - eof);
                n = 0;
            } else if seof == 0 {
                ctx.num = n;
                return (-1, out.len() - out_start);
            }
        }
        ctx.num = n;
        let written = out.len() - out_start;
        let rv = if seof == 0 || (eof > 0 && n == 0) {
            0
        } else {
            1
        };
        (rv, written)
    }

    fn evp_decode_final(ctx: &mut EvpCtx, out: &mut Vec<u8>) -> i32 {
        if ctx.num != 0 {
            let n = ctx.num;
            let mut eof = 0usize;
            if ctx.enc_data[n - 1] == b'=' {
                eof += 1;
                if n > 1 && ctx.enc_data[n - 2] == b'=' {
                    eof += 1;
                }
            }
            let out_start = out.len();
            let Some(written) = evp_decode_block(&ctx.enc_data[..n], out) else {
                out.truncate(out_start);
                return -1;
            };
            if eof > written {
                out.truncate(out_start);
                return -1;
            }
            out.truncate(out.len() - eof);
            ctx.init();
        }
        1
    }

    // Mirror OpenSSL 3.x `crypto/evp/bio_b64.c::b64_read` with a fixed
    // 1024-byte `tmp` array so shift lengths, `p == q` fall-throughs, and
    // post-loop `(j == i) && (num == 0)` double-shifts match byte-for-byte.
    let mut tmp = [0u8; B64_BLOCK_SIZE2];
    let mut tmp_len = 0usize;
    let mut probe = Vec::with_capacity(B64_BLOCK_SIZE2);
    let mut tmp_nl = false;
    let mut start = true;
    let mut cont = 1i32;
    let mut ctx = EvpCtx::new();
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(value.len() * 3 / 4);

    while cont > 0 {
        let take = (B64_BLOCK_SIZE2 - tmp_len).min(value.len() - pos);
        let (mut i, read_ok) = if take == 0 {
            cont = 0;
            if tmp_len == 0 {
                break;
            }
            let i = tmp_len;
            tmp_len = 0;
            (i, false)
        } else {
            tmp[tmp_len..tmp_len + take].copy_from_slice(&value[pos..pos + take]);
            pos += take;
            let i = tmp_len + take;
            tmp_len = i;
            (i, true)
        };
        if read_ok && start {
            let mut p = 0usize;
            let mut q = 0usize;
            let mut num = 0usize;
            let mut j = 0usize;
            while j < i {
                let ch = tmp[q];
                q += 1;
                if ch != b'\n' {
                    j += 1;
                    continue;
                }
                if tmp_nl {
                    p = q;
                    tmp_nl = false;
                    j += 1;
                    continue;
                }
                probe.clear();
                let (k, written) = evp_decode_update(&mut ctx, &tmp[p..q], &mut probe);
                num = written;
                if k <= 0 && num == 0 && start {
                    ctx.init();
                } else {
                    if p != 0 {
                        i -= p;
                        tmp.copy_within(p..p + i, 0);
                    }
                    start = false;
                    break;
                }
                p = q;
                j += 1;
            }
            if j == i && num == 0 {
                if p == 0 {
                    if i == B64_BLOCK_SIZE2 {
                        tmp_nl = true;
                        tmp_len = 0;
                    }
                    continue;
                } else if p != q {
                    let n = q - p;
                    tmp.copy_within(p..p + n, 0);
                    tmp_len = n;
                    ctx.init();
                    continue;
                } else {
                    tmp_len = 0;
                }
            } else {
                tmp_len = 0;
            }
            ctx.init();
            start = false;
        } else if read_ok {
            tmp_len = 0;
        }
        if !read_ok && start {
            break;
        }
        let out_start = out.len();
        let (k, _) = evp_decode_update(&mut ctx, &tmp[..i], &mut out);
        if k < 0 {
            out.truncate(out_start);
            cont = -1;
            break;
        }
        if k == 0 {
            cont = 0;
            break;
        }
    }
    if cont == 0 {
        let _ = evp_decode_final(&mut ctx, &mut out);
    }
    (!out.is_empty()).then_some(out)
}

/// Line-oriented MIME Base64 view for URL-safe inputs and non-OpenSSL
/// line-filtering decoders:
/// - Treats only `SP`, `HTAB`, and `CR` (`B64_WS`, never `0x0B`/`0x0C`) as
///   ignorable whitespace anywhere inside a line.
/// - Treats blank/whitespace-only lines as exiting the leading-header phase
///   (`started = true`) and treats `'-'` as an end-of-stream marker when
///   `!url_safe` (matching OpenSSL `B64_EOF`).
/// - Skips invalid lines (non-Base64 bytes, malformed `=`, or leading lines
///   whose raw length before `\n` is `>= 1024` bytes, including `\r`).
/// - Counts only non-`B64_WS` Base64/`=` bytes toward quantum alignment.
fn base64_valid_lines(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    const B64_BLOCK_SIZE2: usize = 1024;
    let is_b64_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\r');
    let mut filtered = Vec::with_capacity(value.len());
    let mut line_buf = Vec::new();
    let mut skipped_any = false;
    let mut started = false;
    let mut accumulated = 0usize;
    let mut pos = 0usize;
    while pos < value.len() {
        let (mut raw_line, is_eof_line, next_pos) =
            match wafi_common::find::byte(b'\n', &value[pos..]) {
                Some(rel) => {
                    let nl = pos + rel;
                    (&value[pos..nl], nl + 1 == value.len(), nl + 1)
                }
                None => (&value[pos..], false, value.len()),
            };
        pos = next_pos;
        if !started && raw_line.len() >= B64_BLOCK_SIZE2 {
            skipped_any = true;
            if is_eof_line {
                let rem_start = (raw_line.len() / B64_BLOCK_SIZE2) * B64_BLOCK_SIZE2;
                raw_line = &raw_line[rem_start..];
            } else {
                continue;
            }
        }
        line_buf.clear();
        let mut valid = true;
        let mut hit_dash_eof = false;
        let mut pad_count = 0usize;
        for &b in raw_line {
            if is_b64_ws(b) {
                continue;
            }
            if !url_safe && b == b'-' {
                hit_dash_eof = true;
                break;
            }
            if b == b'=' {
                pad_count += 1;
                line_buf.push(b);
            } else if pad_count == 0 && b64_val(b, url_safe).is_some() {
                line_buf.push(b);
            } else {
                valid = false;
                break;
            }
        }
        if valid && line_buf.is_empty() {
            if hit_dash_eof {
                skipped_any = true;
                if started {
                    break;
                }
            } else {
                started = true;
            }
            continue;
        }
        if valid
            && pad_count > 0
            && (pad_count > 2 || !(accumulated + line_buf.len()).is_multiple_of(4))
        {
            valid = false;
        }
        if valid {
            started = true;
            filtered.extend_from_slice(&line_buf);
            accumulated += line_buf.len();
            if hit_dash_eof {
                skipped_any = true;
                break;
            }
        } else {
            skipped_any = true;
        }
    }
    if !skipped_any || filtered.is_empty() {
        return None;
    }
    lenient_base64(&filtered, url_safe)
}

/// Quoted-printable decoded (RFC 2045 §6.7): `=XX` a byte, `=` followed by
/// optional horizontal transport padding (`SP`/`HTAB`) and CRLF/LF a soft
/// line break, anything else as it is.
fn quoted_printable(value: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        if value[i] == b'=' {
            if let (Some(&h), Some(&l)) = (value.get(i + 1), value.get(i + 2)) {
                if let (Some(h), Some(l)) = (hex(h), hex(l)) {
                    out.push(h << 4 | l);
                    i += 3;
                    continue;
                }
            }
            // RFC 2045 §6.7 rule 5: soft line break permits trailing SP/HTAB
            // transport padding between `=` and the line break.
            let mut j = i + 1;
            while matches!(value.get(j), Some(b' ' | b'\t')) {
                j += 1;
            }
            match &value[j..] {
                [b'\r', b'\n', ..] => {
                    i = j + 2;
                    continue;
                }
                [b'\n', ..] => {
                    i = j + 1;
                    continue;
                }
                _ => {}
            }
        }
        out.push(value[i]);
        i += 1;
    }
    out
}
