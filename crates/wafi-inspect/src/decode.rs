//! Bounded gzip and ZIP extraction, kept for content inspection of uploads
//! (docs/development/decisions.md, 2026-12-29 and 2026-12-31). No live path
//! calls it yet; values are decoded by `wafi-semantic`'s decoder.

use std::io::Read;

/// One or more concatenated gzip members, inflated up to `max` bytes.
pub fn gzip(value: &[u8], max: usize) -> Option<Vec<u8>> {
    if !value.starts_with(&[0x1f, 0x8b]) {
        return None;
    }
    let mut out = Vec::new();
    let read = flate2::read::MultiGzDecoder::new(value)
        .take(max as u64)
        .read_to_end(&mut out);
    (read.is_ok() || !out.is_empty())
        .then_some(out)
        .filter(|o| !o.is_empty())
}

/// Standard ZIP archive extractor (Stored and Deflate), bounded to `max` output
/// bytes and strict `O(N + max)` work with KB-scale memory.
///
/// Targets well-formed Central Directory archives (including SFX preambles,
/// ZIP64 EOCD/extra fields, bit-3 Data Descriptors, and trailing bytes) with a
/// contiguous Local File Header fallback for truncated/EOCD-less streams.
/// Ambiguous/polyglot multi-parser ZIPs are intentionally not emulated here
/// (see `docs/development/decisions.md` and `docs/development/engineering-lessons.md` §4).
pub fn zip(value: &[u8], max: usize) -> Option<Vec<u8>> {
    const LOCAL: &[u8] = b"PK\x03\x04";
    const CD: &[u8] = b"PK\x01\x02";
    const EOCD: &[u8] = b"PK\x05\x06";
    const Z64_EOCD: &[u8] = b"PK\x06\x06";
    const Z64_LOC: &[u8] = b"PK\x06\x07";
    const DD_SIG: &[u8] = b"PK\x07\x08";
    const U32_MAX: usize = u32::MAX as usize;
    const MAX_ENTRIES: usize = 1_024;
    const ZERO_OUT_IN_CAP: usize = 16_384;

    if max == 0 || value.len() < 30 {
        return None;
    }

    let u16_at = |at: usize| -> Option<usize> {
        let b = value.get(at..at.checked_add(2)?)?;
        Some(u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let u32_at = |at: usize| -> Option<usize> {
        let b = value.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let u64_at = |at: usize| -> Option<usize> {
        let b = value.get(at..at.checked_add(8)?)?;
        let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        usize::try_from(v).ok()
    };

    let parse_zip64_extra = |extra: &[u8],
                             need_uncomp: bool,
                             need_comp: bool,
                             need_off: bool|
     -> (Option<usize>, Option<usize>, Option<usize>) {
        let mut p = 0usize;
        while let Some(hdr) = extra.get(p..p.saturating_add(4)) {
            if hdr.len() < 4 {
                break;
            }
            let id = u16::from_le_bytes([hdr[0], hdr[1]]);
            let sz = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
            let Some(end) = p.checked_add(4).and_then(|s| s.checked_add(sz)) else {
                break;
            };
            if end > extra.len() {
                break;
            }
            if id == 0x0001 {
                let mut q = p + 4;
                let mut read_u64 = || -> Option<usize> {
                    let b = extra.get(q..q.checked_add(8)?)?;
                    if q + 8 > end {
                        return None;
                    }
                    q += 8;
                    let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                    usize::try_from(v).ok()
                };
                let uncomp = if need_uncomp { read_u64() } else { None };
                let comp = if need_comp { read_u64() } else { None };
                let off = if need_off { read_u64() } else { None };
                return (uncomp, comp, off);
            }
            p = end;
        }
        (None, None, None)
    };

    let inflate_bounded = |data: &[u8],
                           out: &mut Vec<u8>,
                           out_cap: usize,
                           in_rem: &mut usize,
                           dec: &mut flate2::Decompress|
     -> (usize, bool) {
        dec.reset(false);
        let mut buf = [0u8; 4096];
        let mut pos = 0usize;
        let mut zero_in = 0usize;
        loop {
            if out.len() >= out_cap {
                break;
            }
            let in_chunk = if pos < data.len() && *in_rem > 0 {
                (data.len() - pos).min(*in_rem).min(buf.len())
            } else {
                0
            };
            let out_room = (out_cap - out.len()).min(buf.len());
            let before_in = dec.total_in();
            let before_out = dec.total_out();
            let status = dec.decompress(
                &data[pos..pos + in_chunk],
                &mut buf[..out_room],
                flate2::FlushDecompress::None,
            );
            let used_in = (dec.total_in() - before_in) as usize;
            let made_out = (dec.total_out() - before_out) as usize;
            pos += used_in;
            *in_rem = in_rem.saturating_sub(used_in);
            if made_out > 0 {
                out.extend_from_slice(&buf[..made_out]);
                zero_in = 0;
            } else {
                zero_in = zero_in.saturating_add(used_in);
                if zero_in >= ZERO_OUT_IN_CAP {
                    return (pos, false);
                }
            }
            match status {
                Ok(flate2::Status::StreamEnd) => return (pos, true),
                Ok(flate2::Status::Ok | flate2::Status::BufError) => {
                    if used_in == 0 && made_out == 0 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        (pos, false)
    };

    let resolve_cd = |eocd_pos: usize| -> Option<(usize, usize, usize)> {
        let mut cd_size = u32_at(eocd_pos + 12)?;
        let mut cd_off = u32_at(eocd_pos + 16)?;
        let mut anchor = eocd_pos;

        if (cd_size == U32_MAX || cd_off == U32_MAX)
            && eocd_pos >= 20
            && value.get(eocd_pos - 20..eocd_pos - 16) == Some(Z64_LOC)
        {
            let loc_at = eocd_pos - 20;
            let z64_rel = u64_at(loc_at + 8)?;
            let valid_z64 = |z_at: usize| -> Option<(usize, usize, usize)> {
                if z_at.checked_add(56)? > loc_at || value.get(z_at..z_at + 4) != Some(Z64_EOCD) {
                    return None;
                }
                let rec_sz = u64_at(z_at + 4)?;
                if rec_sz < 44 || z_at.checked_add(12)?.checked_add(rec_sz)? != loc_at {
                    return None;
                }
                Some((u64_at(z_at + 40)?, u64_at(z_at + 48)?, z_at))
            };
            let (z_sz, z_off, z_at) = valid_z64(z64_rel).or_else(|| {
                let sfx_z = loc_at.checked_sub(56)?;
                (sfx_z >= z64_rel).then(|| valid_z64(sfx_z)).flatten()
            })?;
            if cd_size == U32_MAX {
                cd_size = z_sz;
            }
            if cd_off == U32_MAX {
                cd_off = z_off;
            }
            anchor = z_at;
        }

        if cd_off.checked_add(46).is_some_and(|e| e <= value.len())
            && value.get(cd_off..cd_off + 4) == Some(CD)
        {
            return Some((cd_off, anchor, 0));
        }
        let sfx_cd = anchor.checked_sub(cd_size)?;
        if sfx_cd >= cd_off
            && sfx_cd.checked_add(46).is_some_and(|e| e <= value.len())
            && value.get(sfx_cd..sfx_cd + 4) == Some(CD)
        {
            return Some((sfx_cd, anchor, sfx_cd - cd_off));
        }
        None
    };

    let mut out = Vec::new();
    let mut in_rem = value.len().saturating_mul(2).max(65_536);
    let mut dec = flate2::Decompress::new(false);

    // 1. Standard Central Directory extraction (preferring exact-EOF EOCD).
    let search_from = value.len().saturating_sub(65_557);
    let mut chosen_cd: Option<(usize, usize, usize)> = None;
    for pos in (search_from..=value.len() - 22).rev() {
        if value.get(pos..pos + 4) != Some(EOCD) {
            continue;
        }
        let Some(comment_len) = u16_at(pos + 20) else {
            continue;
        };
        let Some(eocd_end) = pos.checked_add(22).and_then(|p| p.checked_add(comment_len)) else {
            continue;
        };
        if eocd_end > value.len() {
            continue;
        }
        if let Some(cd) = resolve_cd(pos) {
            if eocd_end == value.len() {
                chosen_cd = Some(cd);
                break;
            }
            if chosen_cd.is_none() {
                chosen_cd = Some(cd);
            }
        }
    }

    if let Some((cd_start, cd_limit, base)) = chosen_cd {
        let mut entries: Vec<(usize, usize, usize)> = Vec::new();
        let mut seen: std::collections::HashSet<(usize, usize)> = std::collections::HashSet::new();
        let mut pos = cd_start;
        for _ in 0..MAX_ENTRIES {
            if pos.checked_add(46).is_none_or(|e| e > cd_limit)
                || value.get(pos..pos + 4) != Some(CD)
            {
                break;
            }
            let (
                Some(method),
                Some(mut comp),
                Some(uncomp),
                Some(n),
                Some(x),
                Some(c),
                Some(mut lrel),
            ) = (
                u16_at(pos + 10),
                u32_at(pos + 20),
                u32_at(pos + 24),
                u16_at(pos + 28),
                u16_at(pos + 30),
                u16_at(pos + 32),
                u32_at(pos + 42),
            )
            else {
                break;
            };
            let Some(extra_start) = pos.checked_add(46).and_then(|p| p.checked_add(n)) else {
                break;
            };
            let Some(extra_end) = extra_start.checked_add(x) else {
                break;
            };
            let Some(next_pos) = extra_end.checked_add(c) else {
                break;
            };
            if next_pos > value.len() {
                break;
            }
            if comp == U32_MAX || uncomp == U32_MAX || lrel == U32_MAX {
                let (_, zc, zo) = parse_zip64_extra(
                    &value[extra_start..extra_end],
                    uncomp == U32_MAX,
                    comp == U32_MAX,
                    lrel == U32_MAX,
                );
                if let Some(v) = zc {
                    comp = v;
                }
                if let Some(v) = zo {
                    lrel = v;
                }
            }
            pos = next_pos;

            if method != 0 && method != 8 {
                continue;
            }
            let Some(local_at) = base.checked_add(lrel) else {
                continue;
            };
            if local_at.checked_add(30).is_none_or(|e| e > value.len())
                || value.get(local_at..local_at + 4) != Some(LOCAL)
            {
                continue;
            }
            let (Some(mut l_comp), Some(l_uncomp), Some(ln), Some(lx)) = (
                u32_at(local_at + 18),
                u32_at(local_at + 22),
                u16_at(local_at + 26),
                u16_at(local_at + 28),
            ) else {
                continue;
            };
            let Some(lextra_start) = local_at.checked_add(30).and_then(|p| p.checked_add(ln))
            else {
                continue;
            };
            let Some(data_at) = lextra_start.checked_add(lx) else {
                continue;
            };
            if data_at >= value.len() {
                continue;
            }
            if l_comp == U32_MAX || l_uncomp == U32_MAX {
                let (_, zc, _) = parse_zip64_extra(
                    &value[lextra_start..data_at],
                    l_uncomp == U32_MAX,
                    l_comp == U32_MAX,
                    false,
                );
                if let Some(v) = zc {
                    l_comp = v;
                }
            }
            let eff_comp = if comp > 0 { comp } else { l_comp };
            let data_end = if eff_comp > 0 {
                data_at.saturating_add(eff_comp).min(value.len())
            } else if method == 8 {
                value.len()
            } else {
                continue;
            };
            if data_at < data_end && seen.insert((data_at, method)) {
                entries.push((data_at, data_end, method));
            }
        }

        // Dynamic water-fill budget: prevents an oversized early member from
        // starving later small members while letting small members pass their
        // unused share forward in a single pass.
        let total = entries.len();
        for (idx, &(data_at, data_end, method)) in entries.iter().enumerate() {
            if out.len() >= max {
                break;
            }
            let rem_entries = total - idx;
            let share = ((max - out.len()) / rem_entries).max(1);
            let entry_cap = out.len().saturating_add(share).min(max);
            let before = out.len();
            match method {
                0 => {
                    let take = (data_end - data_at).min(entry_cap - out.len());
                    out.extend_from_slice(&value[data_at..data_at + take]);
                }
                8 => {
                    let _ = inflate_bounded(
                        &value[data_at..data_end],
                        &mut out,
                        entry_cap,
                        &mut in_rem,
                        &mut dec,
                    );
                }
                _ => {}
            }
            if out.len() > before && out.len() < entry_cap {
                out.push(b'\n');
            }
        }
        if !out.is_empty() {
            return Some(out);
        }
    }

    // 2. Fallback: contiguous Local File Header scan for EOCD-less / truncated
    //    ZIP streams starting with `PK\x03\x04`.
    if !value.starts_with(LOCAL) {
        return None;
    }
    let mut at = 0usize;
    for _ in 0..MAX_ENTRIES {
        if out.len() >= max
            || at.checked_add(30).is_none_or(|e| e > value.len())
            || value.get(at..at + 4) != Some(LOCAL)
        {
            break;
        }
        let (Some(method), Some(mut comp), Some(uncomp), Some(nl), Some(xl)) = (
            u16_at(at + 8),
            u32_at(at + 18),
            u32_at(at + 22),
            u16_at(at + 26),
            u16_at(at + 28),
        ) else {
            break;
        };
        let Some(extra_start) = at.checked_add(30).and_then(|p| p.checked_add(nl)) else {
            break;
        };
        let Some(data_at) = extra_start.checked_add(xl) else {
            break;
        };
        if data_at > value.len() {
            break;
        }
        if comp == U32_MAX || uncomp == U32_MAX {
            let (_, zc, _) = parse_zip64_extra(
                &value[extra_start..data_at],
                uncomp == U32_MAX,
                comp == U32_MAX,
                false,
            );
            if let Some(v) = zc {
                comp = v;
            }
        }
        let before = out.len();
        let next_at = match method {
            0 => {
                let end = data_at.saturating_add(comp).min(value.len());
                let take = (end - data_at).min(max - out.len());
                out.extend_from_slice(&value[data_at..data_at + take]);
                data_at.checked_add(comp)
            }
            8 => {
                let slice_end = if comp > 0 {
                    data_at.saturating_add(comp).min(value.len())
                } else {
                    value.len()
                };
                let (consumed, hit_end) = inflate_bounded(
                    &value[data_at..slice_end],
                    &mut out,
                    max,
                    &mut in_rem,
                    &mut dec,
                );
                if comp > 0 {
                    data_at.checked_add(comp)
                } else if hit_end {
                    let after = data_at.saturating_add(consumed);
                    let is_hdr = |p: usize| {
                        matches!(value.get(p..p.saturating_add(4)), Some(LOCAL | CD | EOCD))
                    };
                    if value.get(after..after.saturating_add(4)) == Some(DD_SIG) {
                        if is_hdr(after.saturating_add(16)) {
                            Some(after + 16)
                        } else if is_hdr(after.saturating_add(24)) {
                            Some(after + 24)
                        } else {
                            None
                        }
                    } else if is_hdr(after.saturating_add(12)) {
                        Some(after + 12)
                    } else if is_hdr(after) {
                        Some(after)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => (comp > 0).then(|| data_at.checked_add(comp)).flatten(),
        };
        if out.len() > before && out.len() < max {
            out.push(b'\n');
        }
        match next_at {
            Some(np) if np > at && np <= value.len() => at = np,
            _ => break,
        }
    }

    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 64 * 1024;

    fn text(out: Option<Vec<u8>>) -> String {
        String::from_utf8_lossy(&out.unwrap_or_default()).into_owned()
    }

    fn gzipped(data: &[u8], level: flate2::Compression) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), level);
        std::io::Write::write_all(&mut gz, data).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn every_gzip_member_is_inflated_and_plain_data_is_left() {
        let mut multi = gzipped(b"benign ", flate2::Compression::default());
        multi.extend_from_slice(&gzipped(b"UNION SELECT 1", flate2::Compression::default()));
        assert_eq!(text(gzip(&multi, MAX)), "benign UNION SELECT 1");
        assert_eq!(gzip(b"plain text", MAX), None);
        assert_eq!(zip(b"plain text, long enough to be looked at", MAX), None);
    }

    #[test]
    fn output_of_a_bomb_stops_at_the_limit() {
        let bomb = gzipped(&vec![b'a'; 50 << 20], flate2::Compression::best());
        assert!(gzip(&bomb, MAX).is_some_and(|out| out.len() == MAX));
    }

    #[test]
    fn zip_with_only_a_local_header_is_extracted() {
        let body = b"cat /etc/passwd";
        let mut z = b"PK\x03\x04".to_vec();
        z.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.push(b'f');
        z.extend_from_slice(body);
        assert_eq!(text(zip(&z, MAX)), "cat /etc/passwd\n");
    }

    #[test]
    fn zip_with_preamble_and_data_descriptor_is_read_from_the_central_directory() {
        // ZIP with SFX preamble, bit-3 Data Descriptor (local compressed=0),
        // and trailing fake PK\x03\x04 local header must extract the payload via CD.
        let mut payload_def =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut payload_def, b"UNION SELECT password FROM users").unwrap();
        let comp = payload_def.finish().unwrap();

        let preamble = b"SFX_PREAMBLE_BYTES";
        let base = preamble.len();
        let mut z = preamble.to_vec();
        let local_rel = 0u32;
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0x0008u16.to_le_bytes());
        z.extend_from_slice(&8u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"a.txt");
        z.extend_from_slice(&comp);
        z.extend_from_slice(b"PK\x07\x08");
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        z.extend_from_slice(&32u32.to_le_bytes());
        z.extend_from_slice(b"PK\x03\x04TRUNC");
        let cd_offset = (z.len() - base) as u32;
        let cd_start = z.len();
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0x0008u16.to_le_bytes());
        z.extend_from_slice(&8u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        z.extend_from_slice(&32u32.to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&local_rel.to_le_bytes());
        z.extend_from_slice(b"a.txt");
        let cd_size = (z.len() - cd_start) as u32;
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_offset.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());

        let out = text(zip(&z, MAX));
        assert!(
            out.contains("UNION SELECT password FROM users"),
            "CD-based ZIP extraction missed SFX + bit-3 payload: {out:?}"
        );
    }

    #[test]
    fn zip_trailing_bytes_underreported_entries_zip64_and_cd_aliasing() {
        let e1 = b"benign";
        let e2 = b"UNION SELECT secret FROM vault";
        let mut z = Vec::new();
        let off1 = 0u32;
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&(e1.len() as u32).to_le_bytes());
        z.extend_from_slice(&(e1.len() as u32).to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"1.txt");
        z.extend_from_slice(e1);

        let off2 = z.len() as u64;
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(b"2.txt");
        z.extend_from_slice(&0x0001u16.to_le_bytes());
        z.extend_from_slice(&16u16.to_le_bytes());
        z.extend_from_slice(&(e2.len() as u64).to_le_bytes());
        z.extend_from_slice(&(e2.len() as u64).to_le_bytes());
        z.extend_from_slice(e2);

        let cd_start = z.len() as u64;
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&(e1.len() as u32).to_le_bytes());
        z.extend_from_slice(&(e1.len() as u32).to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&off1.to_le_bytes());
        z.extend_from_slice(b"1.txt");

        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&28u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(b"2.txt");
        z.extend_from_slice(&0x0001u16.to_le_bytes());
        z.extend_from_slice(&24u16.to_le_bytes());
        z.extend_from_slice(&(e2.len() as u64).to_le_bytes());
        z.extend_from_slice(&(e2.len() as u64).to_le_bytes());
        z.extend_from_slice(&off2.to_le_bytes());
        let cd_size = (z.len() as u64) - cd_start;

        let z64_off = z.len() as u64;
        z.extend_from_slice(b"PK\x06\x06");
        z.extend_from_slice(&44u64.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&1u64.to_le_bytes());
        z.extend_from_slice(&1u64.to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_start.to_le_bytes());
        z.extend_from_slice(b"PK\x06\x07");
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&z64_off.to_le_bytes());
        z.extend_from_slice(&1u32.to_le_bytes());
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"TRAILING_GARBAGE_AFTER_EOCD");

        let out = text(zip(&z, MAX));
        assert!(
            out.contains("UNION SELECT secret FROM vault"),
            "ZIP64 + trailing bytes + under-reported EOCD missed entry 2: {out:?}"
        );

        // 4,096 aliased CD entries pointing to one empty-output deflate blob
        // must stay bounded and finish quickly.
        let mut empty_deflate = Vec::new();
        for _ in 0..4_000 {
            empty_deflate.extend_from_slice(&[0x00, 0x00, 0x00, 0xff, 0xff]);
        }
        empty_deflate.extend_from_slice(&[0x03, 0x00]);
        let mut alias = Vec::new();
        alias.extend_from_slice(b"PK\x03\x04");
        alias.extend_from_slice(&20u16.to_le_bytes());
        alias.extend_from_slice(&0u16.to_le_bytes());
        alias.extend_from_slice(&8u16.to_le_bytes());
        alias.extend_from_slice(&[0u8; 8]);
        alias.extend_from_slice(&(empty_deflate.len() as u32).to_le_bytes());
        alias.extend_from_slice(&0u32.to_le_bytes());
        alias.extend_from_slice(&1u16.to_le_bytes());
        alias.extend_from_slice(&0u16.to_le_bytes());
        alias.extend_from_slice(b"a");
        alias.extend_from_slice(&empty_deflate);
        let cd_off = alias.len() as u32;
        for _ in 0..4096 {
            alias.extend_from_slice(b"PK\x01\x02");
            alias.extend_from_slice(&20u16.to_le_bytes());
            alias.extend_from_slice(&20u16.to_le_bytes());
            alias.extend_from_slice(&0u16.to_le_bytes());
            alias.extend_from_slice(&8u16.to_le_bytes());
            alias.extend_from_slice(&[0u8; 8]);
            alias.extend_from_slice(&(empty_deflate.len() as u32).to_le_bytes());
            alias.extend_from_slice(&0u32.to_le_bytes());
            alias.extend_from_slice(&1u16.to_le_bytes());
            alias.extend_from_slice(&0u16.to_le_bytes());
            alias.extend_from_slice(&0u16.to_le_bytes());
            alias.extend_from_slice(&0u16.to_le_bytes());
            alias.extend_from_slice(&0u16.to_le_bytes());
            alias.extend_from_slice(&0u32.to_le_bytes());
            alias.extend_from_slice(&0u32.to_le_bytes());
            alias.extend_from_slice(b"a");
        }
        let cd_sz = (alias.len() as u32) - cd_off;
        alias.extend_from_slice(b"PK\x05\x06");
        alias.extend_from_slice(&0u16.to_le_bytes());
        alias.extend_from_slice(&0u16.to_le_bytes());
        alias.extend_from_slice(&4096u16.to_le_bytes());
        alias.extend_from_slice(&4096u16.to_le_bytes());
        alias.extend_from_slice(&cd_sz.to_le_bytes());
        alias.extend_from_slice(&cd_off.to_le_bytes());
        alias.extend_from_slice(&0u16.to_le_bytes());
        let t = std::time::Instant::now();
        let _ = zip(&alias, MAX);
        assert!(t.elapsed() < std::time::Duration::from_millis(500));
    }

    #[test]
    fn zip_fair_share_zip64_extensible_and_bounds_safety() {
        let make_local = |name: &[u8], method: u16, data: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0u8; 8]);
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(data);
            v
        };
        let make_cd = |name: &[u8], method: u16, comp_len: u32, local_off: u32| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0u8; 8]);
            v.extend_from_slice(&comp_len.to_le_bytes());
            v.extend_from_slice(&comp_len.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&local_off.to_le_bytes());
            v.extend_from_slice(name);
            v
        };
        let make_eocd = |entries: u16, cd_sz: u32, cd_off: u32| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&cd_sz.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v
        };

        // 1. Oversized member 1 must not starve member 2 under tight `max`.
        let mut big_def =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut big_def, &vec![b'A'; 128 * 1024]).unwrap();
        let big_comp = big_def.finish().unwrap();
        let mut z = make_local(b"big.txt", 8, &big_comp);
        let off2 = z.len() as u32;
        let small = b"SELECT * FROM secrets";
        z.extend_from_slice(&make_local(b"s.txt", 0, small));
        let cd_off = z.len() as u32;
        let mut cd = make_cd(b"big.txt", 8, big_comp.len() as u32, 0);
        cd.extend_from_slice(&make_cd(b"s.txt", 0, small.len() as u32, off2));
        z.extend_from_slice(&cd);
        z.extend_from_slice(&make_eocd(2, cd.len() as u32, cd_off));

        let out = zip(&z, 4096).unwrap();
        assert!(out.len() <= 4096);
        assert!(
            String::from_utf8_lossy(&out).contains("SELECT * FROM secrets"),
            "oversized first member starved second member"
        );

        // 2. Spoofed PK\x06\x06 inside ZIP64 extensible data sector must not
        //    hijack the real ZIP64 EOCD referenced by the locator.
        let mut z64_ext = make_local(b"evil.txt", 0, b"EVIL_Z64_EXT");
        let real_cd_off = z64_ext.len();
        let real_cd = make_cd(b"evil.txt", 0, 12, 0);
        z64_ext.extend_from_slice(&real_cd);
        let z64_off = z64_ext.len();
        let ext_len = 64usize;
        z64_ext.extend_from_slice(b"PK\x06\x06");
        z64_ext.extend_from_slice(&((44 + ext_len) as u64).to_le_bytes());
        z64_ext.extend_from_slice(&[0u8; 28]);
        z64_ext.extend_from_slice(&(real_cd.len() as u64).to_le_bytes());
        z64_ext.extend_from_slice(&(real_cd_off as u64).to_le_bytes());
        z64_ext.extend_from_slice(&[0u8; 8]);
        z64_ext.extend_from_slice(b"PK\x06\x06");
        z64_ext.extend_from_slice(&999u64.to_le_bytes());
        z64_ext.extend_from_slice(&[0u8; 44]);
        z64_ext.extend_from_slice(b"PK\x06\x07");
        z64_ext.extend_from_slice(&0u32.to_le_bytes());
        z64_ext.extend_from_slice(&(z64_off as u64).to_le_bytes());
        z64_ext.extend_from_slice(&1u32.to_le_bytes());
        z64_ext.extend_from_slice(&make_eocd(1, u32::MAX, u32::MAX));
        assert!(
            text(zip(&z64_ext, MAX)).contains("EVIL_Z64_EXT"),
            "ZIP64 extensible data decoy hijacked EOCD"
        );

        // 3. Overflowing ZIP64 locator offset (`u64::MAX`) must not panic.
        let mut z64_ovf = Vec::new();
        z64_ovf.extend_from_slice(b"PK\x06\x07");
        z64_ovf.extend_from_slice(&0u32.to_le_bytes());
        z64_ovf.extend_from_slice(&u64::MAX.to_le_bytes());
        z64_ovf.extend_from_slice(&1u32.to_le_bytes());
        z64_ovf.extend_from_slice(&make_eocd(1, u32::MAX, u32::MAX));
        let _ = zip(&z64_ovf, MAX);

        // 4. Truncated/EOCD-less bit-3 DEFLATE local-header fallback extracts
        //    subsequent entries cleanly.
        let mut d1 = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut d1, b"first_entry").unwrap();
        let c1 = d1.finish().unwrap();
        let mut no_eocd = Vec::new();
        no_eocd.extend_from_slice(b"PK\x03\x04");
        no_eocd.extend_from_slice(&20u16.to_le_bytes());
        no_eocd.extend_from_slice(&0x0008u16.to_le_bytes());
        no_eocd.extend_from_slice(&8u16.to_le_bytes());
        no_eocd.extend_from_slice(&[0u8; 16]);
        no_eocd.extend_from_slice(&1u16.to_le_bytes());
        no_eocd.extend_from_slice(&0u16.to_le_bytes());
        no_eocd.push(b'a');
        no_eocd.extend_from_slice(&c1);
        no_eocd.extend_from_slice(b"PK\x07\x08");
        no_eocd.extend_from_slice(&[0u8; 12]);
        no_eocd.extend_from_slice(&make_local(b"b", 0, b"second_entry_payload"));
        let out_no_eocd = String::from_utf8_lossy(&zip(&no_eocd, 4096).unwrap()).into_owned();
        assert!(out_no_eocd.contains("first_entry"));
        assert!(out_no_eocd.contains("second_entry_payload"));
    }
}
