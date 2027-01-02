//! permessage-deflate (RFC 7692) on an inspected connection: what the
//! gateway agrees to, and inflating what the client compresses.

use wafi_http_types::{HeaderMap, HeaderValue, header};

/// permessage-deflate (RFC 7692) as agreed with a client on an inspected
/// connection: the client may compress its messages; the gateway never
/// compresses (RSV1 is never set on what it sends, which the extension
/// allows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Deflate {
    /// The client starts each message with an empty window: the inflater is
    /// reset after every message.
    pub(super) client_no_context_takeover: bool,
}

/// The `Sec-WebSocket-Extensions` answer for the first acceptable
/// permessage-deflate offer of a client, and what it agrees to. An offer
/// with an unknown, repeated or malformed parameter is passed over, as
/// RFC 7692 section 5 asks; the server's own parameters are echoed (the
/// gateway does not compress, so any window and no context takeover suit
/// it), the client's window is left to the client (inflating with the
/// largest window reads any smaller one).
pub(super) fn negotiate_deflate(headers: &HeaderMap) -> Option<(HeaderValue, Deflate)> {
    use std::fmt::Write as _;
    let window = |v: Option<&str>| {
        v.map(|v| v.trim_matches('"'))
            .filter(|v| !v.is_empty() && v.len() <= 2 && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|bits| (8..=15).contains(bits))
    };
    for value in headers.get_all(header::SEC_WEBSOCKET_EXTENSIONS) {
        let Ok(text) = value.to_str() else { continue };
        'offer: for offer in text.split(',') {
            let mut parts = offer.split(';').map(str::trim);
            if !parts
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("permessage-deflate"))
            {
                continue;
            }
            let mut seen = [false; 4];
            let (mut server_nct, mut client_nct, mut server_bits) = (false, false, None);
            for part in parts {
                let (key, value) = match part.split_once('=') {
                    Some((k, v)) => (k.trim(), Some(v.trim())),
                    None => (part, None),
                };
                let slot = match key.to_ascii_lowercase().as_str() {
                    "server_no_context_takeover" if value.is_none() => {
                        server_nct = true;
                        0
                    }
                    "client_no_context_takeover" if value.is_none() => {
                        client_nct = true;
                        1
                    }
                    "server_max_window_bits" => {
                        let Some(bits) = window(value) else {
                            continue 'offer;
                        };
                        server_bits = Some(bits);
                        2
                    }
                    "client_max_window_bits" => {
                        if value.is_some() && window(value).is_none() {
                            continue 'offer;
                        }
                        3
                    }
                    _ => continue 'offer,
                };
                if std::mem::replace(&mut seen[slot], true) {
                    continue 'offer;
                }
            }
            let mut answer = String::from("permessage-deflate");
            if server_nct {
                answer.push_str("; server_no_context_takeover");
            }
            if let Some(bits) = server_bits {
                let _ = write!(answer, "; server_max_window_bits={bits}");
            }
            if client_nct {
                answer.push_str("; client_no_context_takeover");
            }
            let value = HeaderValue::from_str(&answer).ok()?;
            return Some((
                value,
                Deflate {
                    client_no_context_takeover: client_nct,
                },
            ));
        }
    }
    None
}

/// Estimate compute-pool fairness cost for a decompression job.
///
/// A small decompression bomb (for example, 100 bytes expanding to 1 MiB
/// across stacked codings) burns CPU proportional to its decoded bound,
/// not its compressed wire length.
pub(in crate::site_proxy) fn decode_offload_cost(
    sent: usize,
    limit: usize,
    max_ratio: usize,
    layers: usize,
) -> usize {
    let bound = crate::coding::ratio_limit(sent, limit, max_ratio).max(1);
    let floor = (64 * 1024).min(bound);
    let est = if max_ratio == 0 {
        bound
    } else {
        sent.saturating_mul(max_ratio).clamp(floor, bound)
    };
    est.saturating_mul(layers.clamp(1, crate::coding::MAX_LAYERS))
}

/// Why a compressed message could not be inflated.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum InflateError {
    /// Over the message limit or the decompression ratio once inflated.
    TooLarge,
    /// Not a valid DEFLATE stream.
    Corrupt,
    /// Global gateway body memory budget was exhausted mid-decompression.
    BudgetExceeded,
}

/// Inflate one permessage-deflate message (its payload plus the tail
/// `00 00 FF FF` the sender removed, RFC 7692 section 7.2.2) with the
/// connection's inflater, to at most `limit` bytes and charged against
/// `budget` (when supplied). Uses a fixed stack scratch buffer so `Vec`
/// spare capacity never lets a bomb expand past `limit` or `budget`.
pub(super) fn inflate_message(
    z: &mut flate2::Decompress,
    data: &[u8],
    limit: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>), InflateError> {
    use flate2::{FlushDecompress, Status};
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(InflateError::BudgetExceeded)?),
        None => None,
    };
    let mut input = Vec::with_capacity(data.len() + 4);
    input.extend_from_slice(data);
    input.extend_from_slice(&[0, 0, 0xFF, 0xFF]);
    let mut out = Vec::new();
    let mut scratch = [0u8; 8192];
    let mut at = 0;
    loop {
        let want = limit
            .saturating_sub(out.len())
            .saturating_add(1)
            .min(scratch.len());
        let (in_before, out_before) = (z.total_in(), z.total_out());
        let status = z
            .decompress(&input[at..], &mut scratch[..want], FlushDecompress::Sync)
            .map_err(|_| InflateError::Corrupt)?;
        let consumed = (z.total_in() - in_before) as usize;
        let produced = (z.total_out() - out_before) as usize;
        at += consumed;
        if out.len().saturating_add(produced) > limit {
            return Err(InflateError::TooLarge);
        }
        if produced > 0 {
            if let Some(p) = permit.as_mut()
                && !p.try_grow(produced)
            {
                return Err(InflateError::BudgetExceeded);
            }
            out.extend_from_slice(&scratch[..produced]);
        }
        if status == Status::StreamEnd {
            // A final block (allowed by the extension): the next message
            // starts a new stream.
            z.reset(false);
            if at < input.len() && input[at..] != [0, 0, 0xFF, 0xFF] {
                return Err(InflateError::Corrupt);
            }
            return Ok((out, permit));
        }
        if produced == 0 && (consumed == 0 || at >= input.len()) {
            if at >= input.len() {
                return Ok((out, permit));
            }
            return Err(InflateError::Corrupt);
        }
    }
}
