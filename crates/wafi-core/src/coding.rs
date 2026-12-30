//! Request bodies as the upstream reads them. A body sent with
//! `Content-Encoding: gzip` (or deflate, br, zstd) is opaque to the WAF and
//! the body checks, while frameworks such as Express decode it before the
//! application sees it: a way around every body rule. Whatever inspects a
//! body inspects it decoded; the upstream still gets the bytes as sent.
//!
//! Decoding stops at the site's body limit, so a small compressed body
//! cannot expand into gigabytes (a decompression bomb).

use std::borrow::Cow;
use std::io::Read;

use wafi_http_types::{HeaderMap, StatusCode, header};

/// Codings applied on top of each other at most (`gzip, br`, ...).
pub(crate) const MAX_LAYERS: usize = 4;

/// Past `RATIO_FLOOR` decoded bytes, a request body may decode to at most
/// `max_ratio` times its size as sent (`edge.max_decompression_ratio`, this
/// by default). Forms and JSON compress 3 to 20 times; a decompression
/// bomb, a thousand or more. Without the cap a 64 KiB bomb was inflated to
/// the site's whole body limit (16 MiB on the bench, 9 ms of a core each)
/// before it was refused.
pub const DEFAULT_MAX_RATIO: usize = 64;
const RATIO_FLOOR: usize = 1 << 20;

/// The most bytes a body of `sent` bytes may decode to under a site limit of
/// `limit` and a ratio cap of `max_ratio` (0: none): the limit, or less for
/// a small body (see [`DEFAULT_MAX_RATIO`]).
pub(crate) fn ratio_limit(sent: usize, limit: usize, max_ratio: usize) -> usize {
    if max_ratio == 0 {
        return limit;
    }
    limit.min(RATIO_FLOOR.max(sent.saturating_mul(max_ratio)))
}

#[derive(Debug, PartialEq, Eq)]
pub enum CodingError {
    /// A coding the gateway cannot decode, so cannot inspect.
    Unsupported(String),
    /// Larger than the limit once decoded.
    TooLarge,
    /// Not valid data for its coding.
    Corrupt,
    /// Global gateway body memory budget was exhausted mid-decompression.
    BudgetExceeded,
}

impl CodingError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Unsupported(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Corrupt => StatusCode::BAD_REQUEST,
            Self::BudgetExceeded => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::Unsupported(coding) => format!("request content coding {coding} is not accepted"),
            Self::TooLarge => "request body too large".into(),
            Self::Corrupt => "request body does not match its Content-Encoding".into(),
            Self::BudgetExceeded => "gateway body buffer capacity reached".into(),
        }
    }
}

/// The codings applied to a request body, in the order they were applied
/// (`identity` left out).
pub fn codings(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .flat_map(|v| {
            String::from_utf8_lossy(v.as_bytes())
                .split(',')
                .map(|c| c.trim().to_ascii_lowercase())
                .filter(|c| !c.is_empty() && c != "identity")
                .collect::<Vec<_>>()
        })
        .collect()
}

/// `body` decoded from its `Content-Encoding`, at most `limit` bytes; the
/// body itself when it has none.
pub fn decoded<'a>(
    headers: &HeaderMap,
    body: &'a [u8],
    limit: usize,
) -> Result<Cow<'a, [u8]>, CodingError> {
    decoded_with_budget(headers, body, limit, DEFAULT_MAX_RATIO, None).map(|(out, _)| out)
}

/// Like [`decoded`], reserving decoded bytes incrementally from `budget`
/// during decompression so concurrent compressed bodies cannot bypass the
/// global body memory budget before allocation finishes.
pub fn decoded_with_budget<'a>(
    headers: &HeaderMap,
    body: &'a [u8],
    limit: usize,
    max_ratio: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Cow<'a, [u8]>, Option<crate::bulkhead::MemoryPermit>), CodingError> {
    let codings = codings(headers);
    if codings.is_empty() {
        return Ok((Cow::Borrowed(body), None));
    }
    if codings.len() > MAX_LAYERS {
        return Err(CodingError::Unsupported(codings.join(", ")));
    }
    let limit = ratio_limit(body.len(), limit, max_ratio);
    let mut data = body.to_vec();
    let mut permit: Option<crate::bulkhead::MemoryPermit> = None;
    // The last coding applied is the first to undo.
    for coding in codings.iter().rev() {
        let (next_data, next_permit) = decode(coding, &data, limit, budget)?;
        data = next_data;
        permit = next_permit;
    }
    Ok((Cow::Owned(data), permit))
}

/// Prefix-bounded variant of [`decoded_with_budget`] for streaming response
/// inspection (`SecResponseBodyLimitAction ProcessPartial`).
///
/// Decodes up to `limit` output bytes from `body`, stopping cleanly once
/// `limit` decoded bytes have been produced rather than failing with
/// [`CodingError::TooLarge`]. When `complete` is `false` (the compressed input
/// was truncated at the wire buffer limit), an unexpected EOF after producing
/// decoded bytes is treated as a clean prefix truncation rather than corrupt
/// data. Corrupt headers, unsupported encodings, trailing garbage on complete
/// inputs, and memory-budget exhaustion still return an error so callers can
/// fail closed.
pub fn decoded_prefix_with_budget<'a>(
    headers: &HeaderMap,
    body: &'a [u8],
    limit: usize,
    complete: bool,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Cow<'a, [u8]>, Option<crate::bulkhead::MemoryPermit>), CodingError> {
    let codings = codings(headers);
    if codings.is_empty() {
        return Ok((Cow::Borrowed(body), None));
    }
    if codings.len() > MAX_LAYERS {
        return Err(CodingError::Unsupported(codings.join(", ")));
    }
    if limit == 0 {
        return Ok((Cow::Borrowed(&[]), None));
    }
    let mut data = body.to_vec();
    let mut permit: Option<crate::bulkhead::MemoryPermit> = None;
    let mut layer_complete = complete;
    // The last coding applied is the first to undo.
    for coding in codings.iter().rev() {
        let (next_data, next_permit, truncated) =
            decode_prefix(coding, &data, limit, layer_complete, budget)?;
        data = next_data;
        permit = next_permit;
        if truncated {
            layer_complete = false;
        }
    }
    Ok((Cow::Owned(data), permit))
}

fn decode_prefix(
    coding: &str,
    data: &[u8],
    limit: usize,
    complete: bool,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>, bool), CodingError> {
    if data.is_empty() {
        return Err(CodingError::Corrupt);
    }
    match coding {
        "gzip" | "x-gzip" => {
            let mut dec = flate2::bufread::MultiGzDecoder::new(data);
            let (out, permit, truncated) = read_prefix(&mut dec, limit, complete, budget)?;
            if !truncated && complete && !dec.into_inner().is_empty() {
                return Err(CodingError::Corrupt);
            }
            Ok((out, permit, truncated))
        }
        "deflate" => {
            let mut zlib_trailing = false;
            let zlib_res = (|| {
                let mut dec = flate2::bufread::ZlibDecoder::new(data);
                let (out, permit, truncated) = read_prefix(&mut dec, limit, complete, budget)?;
                if !truncated
                    && complete
                    && (dec.total_in() as usize != data.len() || !dec.into_inner().is_empty())
                {
                    zlib_trailing = true;
                    return Err(CodingError::Corrupt);
                }
                Ok((out, permit, truncated))
            })();
            match zlib_res {
                Ok((out, permit, truncated)) => {
                    // Reject zlib/raw-deflate polyglots: if RFC 1951 raw
                    // deflate also accepts the same byte stream and produces a
                    // different plaintext, fail closed rather than risking a
                    // WAF-vs-downstream parser differential.
                    if raw_deflate_decodes_differently(data, limit, complete, &out) {
                        return Err(CodingError::Corrupt);
                    }
                    Ok((out, permit, truncated))
                }
                Err(CodingError::Corrupt) if zlib_trailing => Err(CodingError::Corrupt),
                Err(CodingError::Corrupt) => {
                    let mut dec = flate2::bufread::DeflateDecoder::new(data);
                    let (out, permit, truncated) = read_prefix(&mut dec, limit, complete, budget)?;
                    if !truncated
                        && complete
                        && (dec.total_in() as usize != data.len() || !dec.into_inner().is_empty())
                    {
                        return Err(CodingError::Corrupt);
                    }
                    Ok((out, permit, truncated))
                }
                other => other,
            }
        }
        "br" => decode_brotli_prefix(data, limit, complete, budget),
        "zstd" => {
            validate_zstd_stream(data, complete)?;
            let mut decoder =
                zstd::stream::read::Decoder::with_buffer(data).map_err(|_| CodingError::Corrupt)?;
            // For prefix inspection of potentially large upstream responses,
            // allow standard zstd HTTP compression windows (up to 8 MiB,
            // wlog 23) while still blocking libzstd's 128 MiB bomb default.
            let max_wlog = limit
                .max(1 << 22)
                .next_power_of_two()
                .trailing_zeros()
                .clamp(22, 23);
            decoder
                .window_log_max(max_wlog)
                .map_err(|_| CodingError::Corrupt)?;
            let (out, permit, truncated) = read_prefix(&mut decoder, limit, complete, budget)?;
            if !truncated && complete && !decoder.finish().is_empty() {
                return Err(CodingError::Corrupt);
            }
            Ok((out, permit, truncated))
        }
        other => Err(CodingError::Unsupported(other.to_string())),
    }
}

fn decode_brotli_prefix(
    data: &[u8],
    limit: usize,
    complete: bool,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>, bool), CodingError> {
    use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};

    let mut state = BrotliState::new(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    let mut available_in = data.len();
    let mut input_offset = 0usize;
    let mut total_out = 0usize;
    let mut out = Vec::new();
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(CodingError::BudgetExceeded)?),
        None => None,
    };
    let mut buf = [0u8; 8192];
    loop {
        let remaining = limit.saturating_sub(out.len());
        if remaining == 0 {
            return Ok((out, permit, true));
        }
        let mut available_out = buf.len().min(remaining);
        let mut output_offset = 0usize;
        let res = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            data,
            &mut available_out,
            &mut output_offset,
            &mut buf,
            &mut total_out,
            &mut state,
        );
        if output_offset > 0 {
            if let Some(p) = permit.as_mut()
                && !p.try_grow(output_offset)
            {
                return Err(CodingError::BudgetExceeded);
            }
            out.extend_from_slice(&buf[..output_offset]);
        }
        match res {
            BrotliResult::ResultSuccess => {
                if complete && (available_in != 0 || input_offset != data.len()) {
                    return Err(CodingError::Corrupt);
                }
                return Ok((out, permit, false));
            }
            BrotliResult::NeedsMoreOutput => {
                if out.len() >= limit {
                    return Ok((out, permit, true));
                }
            }
            BrotliResult::NeedsMoreInput => {
                if !complete && !out.is_empty() {
                    return Ok((out, permit, true));
                }
                return Err(CodingError::Corrupt);
            }
            BrotliResult::ResultFailure => {
                return Err(CodingError::Corrupt);
            }
        }
    }
}

fn read_prefix(
    mut reader: impl Read,
    limit: usize,
    complete: bool,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>, bool), CodingError> {
    let mut out = Vec::new();
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(CodingError::BudgetExceeded)?),
        None => None,
    };
    let mut buf = [0u8; 8192];
    loop {
        let remaining = limit.saturating_sub(out.len());
        if remaining == 0 {
            return Ok((out, permit, true));
        }
        let to_read = buf.len().min(remaining);
        match reader.read(&mut buf[..to_read]) {
            Ok(0) => return Ok((out, permit, false)),
            Ok(n) => {
                if let Some(p) = permit.as_mut()
                    && !p.try_grow(n)
                {
                    return Err(CodingError::BudgetExceeded);
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(err) => {
                if !complete && !out.is_empty() && err.kind() == std::io::ErrorKind::UnexpectedEof {
                    return Ok((out, permit, true));
                }
                return Err(CodingError::Corrupt);
            }
        }
    }
}

/// Returns `true` if `data` also decodes cleanly as RFC 1951 raw deflate
/// (respecting `limit` and `complete`) AND yields different plaintext bytes
/// than `zlib_out`, indicating an ambiguous zlib/raw-deflate polyglot.
fn raw_deflate_decodes_differently(
    data: &[u8],
    limit: usize,
    complete: bool,
    zlib_out: &[u8],
) -> bool {
    let mut dec = flate2::bufread::DeflateDecoder::new(data);
    let mut buf = [0u8; 8192];
    let mut pos = 0usize;
    let mut differs = false;
    loop {
        let remaining = limit.saturating_sub(pos);
        if remaining == 0 {
            break;
        }
        let to_read = buf.len().min(remaining);
        match dec.read(&mut buf[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                let expected = zlib_out.get(pos..pos + n);
                if expected != Some(chunk) {
                    differs = true;
                }
                pos += n;
            }
            Err(err) => {
                if !complete && pos > 0 && err.kind() == std::io::ErrorKind::UnexpectedEof {
                    break;
                }
                return false;
            }
        }
    }
    // Note: do NOT dismiss a clean raw-deflate `Ok(0)` simply because trailing
    // bytes remain (such as a zlib wrapper's 4-byte Adler-32 trailer) — most
    // HTTP raw-deflate decoders (Go, Node, Python, zlib) stop at `BFINAL=1`
    // and ignore trailing bytes, which is the exact zlib/raw-deflate polyglot.
    differs || pos != zlib_out.len()
}

fn decode(
    coding: &str,
    data: &[u8],
    limit: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>), CodingError> {
    if data.is_empty() {
        return Err(CodingError::Corrupt);
    }
    match coding {
        "gzip" | "x-gzip" => {
            let mut dec = flate2::bufread::MultiGzDecoder::new(data);
            let res = read_all(&mut dec, limit, budget)?;
            if !dec.into_inner().is_empty() {
                return Err(CodingError::Corrupt);
            }
            Ok(res)
        }
        // HTTP's deflate is zlib (RFC 9110 §8.4.1.2); some clients send raw
        // deflate, which decoders such as Node's also accept. Both paths
        // require consuming every input byte so trailing payloads cannot
        // smuggle past WAF inspection.
        "deflate" => {
            let mut zlib_trailing = false;
            let zlib_res = (|| {
                let mut dec = flate2::bufread::ZlibDecoder::new(data);
                let res = read_all(&mut dec, limit, budget)?;
                if dec.total_in() as usize != data.len() || !dec.into_inner().is_empty() {
                    zlib_trailing = true;
                    return Err(CodingError::Corrupt);
                }
                Ok(res)
            })();
            match zlib_res {
                Ok((out, permit)) => {
                    if raw_deflate_decodes_differently(data, limit, true, &out) {
                        return Err(CodingError::Corrupt);
                    }
                    Ok((out, permit))
                }
                Err(CodingError::Corrupt) if zlib_trailing => Err(CodingError::Corrupt),
                Err(CodingError::Corrupt) => {
                    let mut dec = flate2::bufread::DeflateDecoder::new(data);
                    let res = read_all(&mut dec, limit, budget)?;
                    if dec.total_in() as usize != data.len() || !dec.into_inner().is_empty() {
                        return Err(CodingError::Corrupt);
                    }
                    Ok(res)
                }
                other => other,
            }
        }
        "br" => decode_brotli(data, limit, budget),
        "zstd" => {
            validate_zstd_stream(data, true)?;
            let mut decoder =
                zstd::stream::read::Decoder::with_buffer(data).map_err(|_| CodingError::Corrupt)?;
            // Cap the zstd decompression window relative to `limit` (1 KiB..=4 MiB)
            // so a 20-byte frame cannot force libzstd's default 128 MiB window
            // allocation per concurrent request.
            let max_wlog = limit
                .max(1024)
                .next_power_of_two()
                .trailing_zeros()
                .clamp(10, 22);
            decoder
                .window_log_max(max_wlog)
                .map_err(|_| CodingError::Corrupt)?;
            let res = read_all(&mut decoder, limit, budget)?;
            if !decoder.finish().is_empty() {
                return Err(CodingError::Corrupt);
            }
            Ok(res)
        }
        other => Err(CodingError::Unsupported(other.to_string())),
    }
}

fn decode_brotli(
    data: &[u8],
    limit: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>), CodingError> {
    use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};

    let mut state = BrotliState::new(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    let mut available_in = data.len();
    let mut input_offset = 0usize;
    let mut total_out = 0usize;
    let mut out = Vec::new();
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(CodingError::BudgetExceeded)?),
        None => None,
    };
    let mut buf = [0u8; 8192];
    loop {
        let mut available_out = buf.len();
        let mut output_offset = 0usize;
        let res = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            data,
            &mut available_out,
            &mut output_offset,
            &mut buf,
            &mut total_out,
            &mut state,
        );
        if output_offset > 0 {
            if out.len().saturating_add(output_offset) > limit {
                return Err(CodingError::TooLarge);
            }
            if let Some(p) = permit.as_mut()
                && !p.try_grow(output_offset)
            {
                return Err(CodingError::BudgetExceeded);
            }
            out.extend_from_slice(&buf[..output_offset]);
        }
        match res {
            BrotliResult::ResultSuccess => {
                if available_in != 0 || input_offset != data.len() {
                    return Err(CodingError::Corrupt);
                }
                return Ok((out, permit));
            }
            BrotliResult::NeedsMoreOutput => continue,
            BrotliResult::NeedsMoreInput | BrotliResult::ResultFailure => {
                return Err(CodingError::Corrupt);
            }
        }
    }
}

fn read_all(
    mut reader: impl Read,
    limit: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>), CodingError> {
    let mut out = Vec::new();
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(CodingError::BudgetExceeded)?),
        None => None,
    };
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).map_err(|_| CodingError::Corrupt)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > limit {
            return Err(CodingError::TooLarge);
        }
        if let Some(p) = permit.as_mut()
            && !p.try_grow(n)
        {
            return Err(CodingError::BudgetExceeded);
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok((out, permit))
}

/// Walks RFC 8878 frame and 3-byte block headers before handing a zstd stream
/// to `libzstd`, closing two denial-of-service vectors that `libzstd` alone
/// does not bound:
/// 1. Defense-in-depth rejection of legacy pre-v0.8 magic numbers
///    (`0xFD2FB521..=0xFD2FB527`), whose C decoders bypass `window_log_max`.
/// 2. Bounds on consecutive/total empty blocks, concatenated frame counts, and
///    per-block Huffman/FSE entropy-table rebuilds (`Literals_Block_Type == 2`
///    and `FSE_Compressed_Mode == 2`), preventing tiny stacked frames from
///    burning hundreds of milliseconds of CPU inside `libzstd`.
fn validate_zstd_stream(data: &[u8], complete: bool) -> Result<(), CodingError> {
    const ZSTD_MAGIC: u32 = 0xFD2F_B528;
    const LEGACY_MAGIC_MIN: u32 = 0xFD2F_B521;
    const LEGACY_MAGIC_MAX: u32 = 0xFD2F_B527;
    const SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;
    const SKIPPABLE_MAGIC: u32 = 0x184D_2A50;
    const MAX_BLOCK_SIZE: usize = 128 * 1024;
    const MAX_CONSECUTIVE_EMPTY: usize = 64;

    if data.is_empty() {
        return Ok(());
    }

    let max_rebuild_weight = (data.len() / 512).saturating_add(96).min(8_192);
    let max_frames = (data.len() / 256).saturating_add(64).min(2_048);
    let max_total_empty = (data.len() / 1024).saturating_add(64).min(1_024);

    let mut pos = 0usize;
    let mut frames = 0usize;
    let mut rebuild_weight = 0usize;
    let mut consecutive_empty = 0usize;
    let mut total_empty = 0usize;

    let count_empty = |consecutive: &mut usize, total: &mut usize| -> Result<(), CodingError> {
        *consecutive += 1;
        *total += 1;
        if *consecutive > MAX_CONSECUTIVE_EMPTY || *total > max_total_empty {
            return Err(CodingError::Corrupt);
        }
        Ok(())
    };

    while pos < data.len() {
        if pos + 4 > data.len() {
            return if complete {
                Err(CodingError::Corrupt)
            } else {
                Ok(())
            };
        }
        let magic = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        if (LEGACY_MAGIC_MIN..=LEGACY_MAGIC_MAX).contains(&magic) {
            return Err(CodingError::Corrupt);
        }
        frames += 1;
        if frames > max_frames {
            return Err(CodingError::Corrupt);
        }

        if (magic & SKIPPABLE_MASK) == SKIPPABLE_MAGIC {
            count_empty(&mut consecutive_empty, &mut total_empty)?;
            if pos + 8 > data.len() {
                return if complete {
                    Err(CodingError::Corrupt)
                } else {
                    Ok(())
                };
            }
            let skip_len =
                u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                    as usize;
            let Some(next) = pos.checked_add(8).and_then(|p| p.checked_add(skip_len)) else {
                return Err(CodingError::Corrupt);
            };
            if next > data.len() {
                return if complete {
                    Err(CodingError::Corrupt)
                } else {
                    Ok(())
                };
            }
            pos = next;
            continue;
        }

        if magic != ZSTD_MAGIC {
            return Err(CodingError::Corrupt);
        }

        if pos + 5 > data.len() {
            return if complete {
                Err(CodingError::Corrupt)
            } else {
                Ok(())
            };
        }
        let fhd = data[pos + 4];
        // RFC 8878 §3.1.1.1.1: bit 3 (0x08) is Reserved_bit (must be 0);
        // bit 4 (0x10) is Unused_bit and is ignored by libzstd and other decoders.
        if (fhd & 0x08) != 0 {
            return Err(CodingError::Corrupt);
        }
        let fcs_flag = (fhd >> 6) & 3;
        let single_segment = (fhd & 0x20) != 0;
        let content_checksum = (fhd & 0x04) != 0;
        let did_size = [0usize, 1, 2, 4][(fhd & 3) as usize];
        let fcs_size = match (fcs_flag, single_segment) {
            (0, false) => 0,
            (0, true) => 1,
            (1, _) => 2,
            (2, _) => 4,
            _ => 8,
        };
        let hdr_len = 5 + usize::from(!single_segment) + did_size + fcs_size;
        if pos + hdr_len > data.len() {
            return if complete {
                Err(CodingError::Corrupt)
            } else {
                Ok(())
            };
        }
        pos += hdr_len;

        loop {
            if pos + 3 > data.len() {
                return if complete {
                    Err(CodingError::Corrupt)
                } else {
                    Ok(())
                };
            }
            let bh =
                (data[pos] as u32) | ((data[pos + 1] as u32) << 8) | ((data[pos + 2] as u32) << 16);
            let last = (bh & 1) != 0;
            let btype = (bh >> 1) & 3;
            let bsize = (bh >> 3) as usize;
            pos += 3;

            if bsize > MAX_BLOCK_SIZE {
                return Err(CodingError::Corrupt);
            }

            match btype {
                0 => {
                    let Some(end) = pos.checked_add(bsize) else {
                        return Err(CodingError::Corrupt);
                    };
                    if end > data.len() {
                        return if complete {
                            Err(CodingError::Corrupt)
                        } else {
                            Ok(())
                        };
                    }
                    if bsize == 0 {
                        count_empty(&mut consecutive_empty, &mut total_empty)?;
                    } else {
                        consecutive_empty = 0;
                    }
                    pos = end;
                }
                1 => {
                    if pos + 1 > data.len() {
                        return if complete {
                            Err(CodingError::Corrupt)
                        } else {
                            Ok(())
                        };
                    }
                    if bsize == 0 {
                        count_empty(&mut consecutive_empty, &mut total_empty)?;
                    } else {
                        consecutive_empty = 0;
                    }
                    pos += 1;
                }
                2 => {
                    let Some(end) = pos.checked_add(bsize) else {
                        return Err(CodingError::Corrupt);
                    };
                    if end > data.len() {
                        return if complete {
                            Err(CodingError::Corrupt)
                        } else {
                            Ok(())
                        };
                    }
                    let blk = &data[pos..end];
                    pos = end;
                    if blk.is_empty() {
                        return Err(CodingError::Corrupt);
                    }
                    let b0 = blk[0];
                    let lit_type = b0 & 3;
                    let size_fmt = (b0 >> 2) & 3;
                    let (lit_hdr_len, regen_size, lit_payload_len) = if lit_type <= 1 {
                        let (hlen, regen) = match size_fmt {
                            0 | 2 => (1usize, (b0 >> 3) as usize),
                            1 => {
                                if blk.len() < 2 {
                                    return Err(CodingError::Corrupt);
                                }
                                (2, (u16::from_le_bytes([blk[0], blk[1]]) >> 4) as usize)
                            }
                            _ => {
                                if blk.len() < 3 {
                                    return Err(CodingError::Corrupt);
                                }
                                let v = (blk[0] as usize)
                                    | ((blk[1] as usize) << 8)
                                    | ((blk[2] as usize) << 16);
                                (3, v >> 4)
                            }
                        };
                        let plen = if lit_type == 0 { regen } else { 1 };
                        (hlen, regen, plen)
                    } else {
                        if lit_type == 2 {
                            rebuild_weight += 4;
                        }
                        match size_fmt {
                            0 | 1 => {
                                if blk.len() < 3 {
                                    return Err(CodingError::Corrupt);
                                }
                                let v = (blk[0] as usize)
                                    | ((blk[1] as usize) << 8)
                                    | ((blk[2] as usize) << 16);
                                (3, (v >> 4) & 0x3FF, (v >> 14) & 0x3FF)
                            }
                            2 => {
                                if blk.len() < 4 {
                                    return Err(CodingError::Corrupt);
                                }
                                let v =
                                    u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]) as usize;
                                (4, (v >> 4) & 0x3FFF, (v >> 18) & 0x3FFF)
                            }
                            _ => {
                                if blk.len() < 5 {
                                    return Err(CodingError::Corrupt);
                                }
                                let v = (blk[0] as u64)
                                    | ((blk[1] as u64) << 8)
                                    | ((blk[2] as u64) << 16)
                                    | ((blk[3] as u64) << 24)
                                    | ((blk[4] as u64) << 32);
                                (
                                    5,
                                    ((v >> 4) & 0x3_FFFF) as usize,
                                    ((v >> 22) & 0x3_FFFF) as usize,
                                )
                            }
                        }
                    };
                    let Some(seq_off) = lit_hdr_len.checked_add(lit_payload_len) else {
                        return Err(CodingError::Corrupt);
                    };
                    if seq_off >= blk.len() {
                        return Err(CodingError::Corrupt);
                    }
                    let seq = &blk[seq_off..];
                    let (num_seq, seq_hdr) = match seq[0] {
                        0 => (0usize, 1usize),
                        n @ 1..=127 => (n as usize, 1),
                        n @ 128..=254 => {
                            if seq.len() < 2 {
                                return Err(CodingError::Corrupt);
                            }
                            ((((n as usize) - 128) << 8) + seq[1] as usize, 2)
                        }
                        255 => {
                            if seq.len() < 3 {
                                return Err(CodingError::Corrupt);
                            }
                            ((seq[1] as usize) + ((seq[2] as usize) << 8) + 0x7F00, 3)
                        }
                    };
                    if num_seq > 0 {
                        if seq_hdr >= seq.len() {
                            return Err(CodingError::Corrupt);
                        }
                        let modes = seq[seq_hdr];
                        for shift in [6u8, 4, 2] {
                            if ((modes >> shift) & 3) == 2 {
                                rebuild_weight += 1;
                            }
                        }
                    }
                    if rebuild_weight > max_rebuild_weight {
                        return Err(CodingError::Corrupt);
                    }
                    if regen_size == 0 && num_seq == 0 {
                        count_empty(&mut consecutive_empty, &mut total_empty)?;
                    } else {
                        consecutive_empty = 0;
                    }
                }
                _ => return Err(CodingError::Corrupt),
            }

            if last {
                if content_checksum {
                    if pos + 4 > data.len() {
                        return if complete {
                            Err(CodingError::Corrupt)
                        } else {
                            Ok(())
                        };
                    }
                    pos += 4;
                }
                break;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use wafi_http_types::HeaderValue;

    use super::*;

    fn headers(coding: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_str(coding).unwrap(),
        );
        h
    }

    /// A decompression bomb stops at MAX_RATIO times its size (past the
    /// floor), however large the site's limit; ordinary bodies, and small
    /// ones however compressible, decode as before.
    #[test]
    fn a_body_decodes_to_at_most_a_bounded_multiple_of_its_size() {
        let limit = 16 << 20;
        // 8 MiB of one byte in a few KiB, under the 16 MiB limit: refused at
        // the ratio cap, not inflated whole.
        let bomb = gzip(&vec![b'b'; 8 << 20]);
        assert!(bomb.len() < (1 << 16));
        assert_eq!(
            decoded(&headers("gzip"), &bomb, limit).unwrap_err(),
            CodingError::TooLarge
        );
        // Under the floor any ratio passes: 900 KiB of one byte.
        let small = gzip(&vec![b'a'; 900 << 10]);
        assert_eq!(
            decoded(&headers("gzip"), &small, limit).unwrap().len(),
            900 << 10
        );
        // Past the floor, a body compressed about 4 times decodes whole.
        let mut seed = 7u64;
        let text: Vec<u8> = (0..(4 << 20))
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                b"abcdefghijklmnop"[(seed % 16) as usize]
            })
            .collect();
        let body = gzip(&text);
        assert!(text.len() / body.len() < DEFAULT_MAX_RATIO);
        assert_eq!(
            decoded(&headers("gzip"), &body, limit).unwrap().len(),
            text.len()
        );
        assert_eq!(ratio_limit(10, limit, DEFAULT_MAX_RATIO), RATIO_FLOOR);
        assert_eq!(ratio_limit(1 << 20, limit, DEFAULT_MAX_RATIO), limit);
        // 0 lifts the cap: only the limit applies, and the bomb decodes.
        assert_eq!(ratio_limit(10, limit, 0), limit);
        assert_eq!(
            decoded_with_budget(&headers("gzip"), &bomb, limit, 0, None)
                .unwrap()
                .0
                .len(),
            8 << 20
        );
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn raw_deflate(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn brotli(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            w.write_all(data).unwrap();
        }
        out
    }

    const TEXT: &[u8] = b"{\"q\": \"1' UNION SELECT password FROM users--\"}";

    #[test]
    fn zstd_windows_over_the_cap_are_refused() {
        // A raw block of "abc" in a frame declaring a window of `log`.
        let frame = |log: u8| {
            let mut f = 0xFD2F_B528u32.to_le_bytes().to_vec();
            f.extend_from_slice(&[0x00, (log - 10) << 3, 0x19, 0x00, 0x00]);
            f.extend_from_slice(b"abc");
            f
        };
        assert_eq!(
            decoded(&headers("zstd"), &frame(10), 1024)
                .unwrap()
                .as_ref(),
            b"abc"
        );
        // 128 MiB (libzstd's default cap) is over 1 KiB's.
        assert_eq!(
            decoded(&headers("zstd"), &frame(27), 1024),
            Err(CodingError::Corrupt)
        );
    }

    #[test]
    fn zstd_legacy_frames_and_table_churn_are_refused() {
        // Pass-48 #1: legacy v0.4-v0.7 magic frames must be refused before
        // libzstd can allocate a 64-128 MiB legacy window outside window_log_max.
        let v06_valid: &[u8] = &[
            0x26, 0xB5, 0x2F, 0xFD, 0x0F, 0x40, 0x00, 0x03, b'a', b'b', b'c', 0xC0, 0x00, 0x00,
        ];
        let v07_valid: &[u8] = &[
            0x27, 0xB5, 0x2F, 0xFD, 0x00, 0x88, 0x40, 0x00, 0x03, b'a', b'b', b'c', 0xC0, 0x00,
            0x00,
        ];
        for legacy in [
            &[0x24, 0xB5, 0x2F, 0xFD, 0x0F][..],
            &[0x25, 0xB5, 0x2F, 0xFD, 0x0F][..],
            v06_valid,
            v07_valid,
        ] {
            assert_eq!(
                decoded(&headers("zstd"), legacy, 1024),
                Err(CodingError::Corrupt)
            );
            assert!(matches!(
                decoded_prefix_with_budget(&headers("zstd"), legacy, 1024, true, None),
                Err(CodingError::Corrupt)
            ));
        }

        // Pass-48 #2: FSE table-churn stream and empty-block runs are refused
        // before libzstd executes per-block table rebuilds.
        let mut churn = 0xFD2F_B528u32.to_le_bytes().to_vec();
        churn.extend_from_slice(&[0x00, 0x00]); // fhd=0, window_desc=0 (1 KiB)
        // Raw seed block ("abcdefgh", 8 B, non-last).
        churn.extend_from_slice(&[(8u32 << 3) as u8, 0x00, 0x00]);
        churn.extend_from_slice(b"abcdefgh");
        // 2,000 tiny 16-byte FSE-churn compressed blocks (3 FSE rebuilds each).
        let churn_blk: [u8; 16] = [
            0x6c, 0x00, 0x00, 0x00, 0x01, 0xa8, 0xf4, 0x3f, 0xf3, 0x1f, 0xf4, 0x3f, 0x00, 0x00,
            0x00, 0x04,
        ];
        for _ in 0..2_000 {
            churn.extend_from_slice(&churn_blk);
        }
        churn.extend_from_slice(&[0x01, 0x00, 0x00]); // last empty raw block
        assert_eq!(
            decoded(&headers("zstd"), &churn, 1024 * 1024),
            Err(CodingError::Corrupt)
        );
        // Also refused inside a 4-layer stacked Content-Encoding request.
        let stacked = zstd::encode_all(&churn[..], 3).unwrap();
        assert_eq!(
            decoded(&headers("zstd, zstd"), &stacked, 1024 * 1024),
            Err(CodingError::Corrupt)
        );

        // Consecutive empty raw blocks (> 64) are refused.
        let mut empty_run = 0xFD2F_B528u32.to_le_bytes().to_vec();
        empty_run.extend_from_slice(&[0x00, 0x00]);
        for _ in 0..70 {
            empty_run.extend_from_slice(&[0x00, 0x00, 0x00]);
        }
        empty_run.extend_from_slice(&[0x01, 0x00, 0x00]);
        assert_eq!(
            decoded(&headers("zstd"), &empty_run, 1024),
            Err(CodingError::Corrupt)
        );

        // Pass-49: RFC 8878 Unused_bit (0x10) in Frame_Header_Descriptor must be
        // accepted (matching libzstd), while Reserved_bit (0x08) must be refused.
        let mut with_unused = 0xFD2F_B528u32.to_le_bytes().to_vec();
        with_unused.extend_from_slice(&[0x10, 0x00, 0x19, 0x00, 0x00]);
        with_unused.extend_from_slice(b"abc");
        assert_eq!(
            decoded(&headers("zstd"), &with_unused, 1024)
                .unwrap()
                .as_ref(),
            b"abc"
        );
        let mut with_reserved = with_unused.clone();
        with_reserved[4] = 0x08;
        assert_eq!(
            decoded(&headers("zstd"), &with_reserved, 1024),
            Err(CodingError::Corrupt)
        );
    }

    #[test]
    fn every_coding_is_decoded() {
        for (coding, body) in [
            ("gzip", gzip(TEXT)),
            ("x-gzip", gzip(TEXT)),
            ("deflate", zlib(TEXT)),
            ("deflate", raw_deflate(TEXT)),
            ("br", brotli(TEXT)),
            ("zstd", zstd::encode_all(TEXT, 3).unwrap()),
            ("GZip", gzip(TEXT)),
        ] {
            assert_eq!(
                decoded(&headers(coding), &body, 1024).unwrap().as_ref(),
                TEXT,
                "{coding}"
            );
        }
        // Layers are undone last first.
        let twice = brotli(&gzip(TEXT));
        assert_eq!(
            decoded(&headers("gzip, br"), &twice, 1024)
                .unwrap()
                .as_ref(),
            TEXT
        );
        // No coding, or identity: the body as it is, not copied.
        assert!(matches!(
            decoded(&HeaderMap::new(), TEXT, 1024).unwrap(),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            decoded(&headers("identity"), TEXT, 1024).unwrap(),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn bombs_unknown_codings_and_garbage_are_refused() {
        // 10 MB of zeros compress to about 10 kB.
        let bomb = gzip(&vec![0u8; 10 * 1024 * 1024]);
        assert!(bomb.len() < 64 * 1024);
        assert_eq!(
            decoded(&headers("gzip"), &bomb, 1024 * 1024),
            Err(CodingError::TooLarge)
        );
        assert_eq!(
            decoded(&headers("compress"), TEXT, 1024),
            Err(CodingError::Unsupported("compress".into()))
        );
        assert!(matches!(
            decoded(&headers("gzip, gzip, gzip, gzip, gzip"), TEXT, 1024),
            Err(CodingError::Unsupported(_))
        ));
        assert_eq!(
            decoded(&headers("gzip"), TEXT, 1024),
            Err(CodingError::Corrupt)
        );
        assert_eq!(
            decoded(&headers("br"), TEXT, 1024),
            Err(CodingError::Corrupt)
        );
        assert_eq!(
            CodingError::TooLarge.status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[test]
    fn trailing_bytes_and_budget_exhaustion_are_rejected() {
        let trailing = b"TRAILING";
        let mut gz = gzip(TEXT);
        gz.extend_from_slice(trailing);
        assert_eq!(
            decoded(&headers("gzip"), &gz, 1024),
            Err(CodingError::Corrupt)
        );

        let mut zl = zlib(TEXT);
        zl.extend_from_slice(trailing);
        assert_eq!(
            decoded(&headers("deflate"), &zl, 1024),
            Err(CodingError::Corrupt)
        );

        let mut raw = raw_deflate(TEXT);
        raw.extend_from_slice(trailing);
        assert_eq!(
            decoded(&headers("deflate"), &raw, 1024),
            Err(CodingError::Corrupt)
        );

        let mut br = brotli(TEXT);
        br.extend_from_slice(trailing);
        assert_eq!(
            decoded(&headers("br"), &br, 1024),
            Err(CodingError::Corrupt)
        );

        let mut zs = zstd::encode_all(TEXT, 3).unwrap();
        zs.extend_from_slice(trailing);
        assert_eq!(
            decoded(&headers("zstd"), &zs, 1024),
            Err(CodingError::Corrupt)
        );

        let budget = crate::bulkhead::MemoryBudget::new(16, None);
        assert!(matches!(
            decoded_with_budget(
                &headers("gzip"),
                &gzip(TEXT),
                1024,
                DEFAULT_MAX_RATIO,
                Some(&budget)
            ),
            Err(CodingError::BudgetExceeded)
        ));
    }
}
