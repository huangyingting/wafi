//! DNS over UDP, for `[[udp]]` listeners with `protocol = "dns"`: only a
//! single well-formed standard query passes, `ANY` and zone transfers are
//! refused, and an oversized reply is cut to a truncated one (`TC`), which
//! makes the client ask again over TCP, so the proxy amplifies little.

use std::borrow::Cow;

const HEADER: usize = 12;
const RESPONSE: u16 = 0x8000;
const OPCODE: u16 = 0x7800;
const TRUNCATED: u16 = 0x0200;
const RECURSION_DESIRED: u16 = 0x0100;
const REFUSED: u16 = 5;
const IXFR: u16 = 251;
const AXFR: u16 = 252;
const ANY: u16 = 255;
const OPT: u16 = 41;

/// A datagram that is not a DNS message as it must be.
#[derive(Debug, PartialEq, Eq)]
pub struct Bad;

/// What to do with a client's query.
#[derive(Debug, PartialEq, Eq)]
pub enum Query {
    Forward,
    /// Answer `REFUSED` with this and do not forward.
    Refuse(Vec<u8>),
}

fn u16_at(msg: &[u8], at: usize) -> Result<u16, Bad> {
    msg.get(at..at + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .ok_or(Bad)
}

/// The end of the name at `at`; a compression pointer (where `compressed`)
/// must point before the name.
fn name_end(msg: &[u8], at: usize, compressed: bool) -> Result<usize, Bad> {
    let mut i = at;
    loop {
        let length = usize::from(*msg.get(i).ok_or(Bad)?);
        match length {
            0 => {
                i += 1;
                break;
            }
            1..=63 => i += 1 + length,
            0xc0.. if compressed => {
                let target = usize::from(u16_at(msg, i)? & 0x3fff);
                if target >= at {
                    return Err(Bad);
                }
                i += 2;
                break;
            }
            _ => return Err(Bad),
        }
        if i - at > 255 {
            return Err(Bad);
        }
    }
    if i - at > 255 || i > msg.len() {
        return Err(Bad);
    }
    Ok(i)
}

/// A client's datagram: one standard query, its additional records
/// (EDNS `OPT`, `TSIG`) well formed, nothing after them.
pub fn check_query(msg: &[u8], refuse_any: bool) -> Result<Query, Bad> {
    if msg.len() < HEADER {
        return Err(Bad);
    }
    let flags = u16_at(msg, 2)?;
    if flags & (RESPONSE | OPCODE | TRUNCATED) != 0
        || u16_at(msg, 4)? != 1
        || u16_at(msg, 6)? != 0
        || u16_at(msg, 8)? != 0
    {
        return Err(Bad);
    }
    let name = name_end(msg, HEADER, false)?;
    let qtype = u16_at(msg, name)?;
    u16_at(msg, name + 2)?;
    let question_end = name + 4;
    let mut at = question_end;
    let mut options = false;
    for _ in 0..u16_at(msg, 10)? {
        let owner = at;
        at = name_end(msg, at, true)?;
        let kind = u16_at(msg, at)?;
        if kind == OPT && (std::mem::replace(&mut options, true) || at != owner + 1) {
            return Err(Bad);
        }
        let data = usize::from(u16_at(msg, at + 8)?);
        at += 10 + data;
        if at > msg.len() {
            return Err(Bad);
        }
    }
    if at != msg.len() {
        return Err(Bad);
    }
    if matches!(qtype, IXFR | AXFR) || (refuse_any && qtype == ANY) {
        let mut reply = msg[..question_end].to_vec();
        let flags = RESPONSE | flags & RECURSION_DESIRED | REFUSED;
        reply[2..4].copy_from_slice(&flags.to_be_bytes());
        reply[10..12].fill(0);
        return Ok(Query::Refuse(reply));
    }
    Ok(Query::Forward)
}

/// A server's reply as it may be sent: as it is up to `max` bytes (0: any
/// size), else its header and question with `TC` set; `None`: drop it.
pub fn limit_response(reply: &[u8], max: usize) -> Option<Cow<'_, [u8]>> {
    if max == 0 || reply.len() <= max {
        return Some(Cow::Borrowed(reply));
    }
    let flags = u16_at(reply, 2).ok()? | TRUNCATED;
    let questions = u16_at(reply, 4).ok()?;
    let end = match questions {
        0 => HEADER,
        1 => name_end(reply, HEADER, false).ok()? + 4,
        _ => return None,
    };
    let mut cut = reply.get(..end)?.to_vec();
    cut[2..4].copy_from_slice(&flags.to_be_bytes());
    cut[6..12].fill(0);
    Some(Cow::Owned(cut))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &[u8], qtype: u16, additional: &[u8], extra: u16) -> Vec<u8> {
        let mut msg = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        msg[10..12].copy_from_slice(&extra.to_be_bytes());
        msg.extend_from_slice(name);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(additional);
        msg
    }

    const NAME: &[u8] = b"\x07example\x03com\0";
    const EDNS: &[u8] = b"\0\0\x29\x10\0\0\0\0\0\0\0";

    #[test]
    fn only_single_standard_queries_pass() {
        assert_eq!(
            check_query(&query(NAME, 1, b"", 0), true),
            Ok(Query::Forward)
        );
        assert_eq!(
            check_query(&query(NAME, 1, EDNS, 1), true),
            Ok(Query::Forward)
        );
        assert_eq!(
            check_query(&query(NAME, ANY, b"", 0), false),
            Ok(Query::Forward)
        );
        let mut response = query(NAME, 1, b"", 0);
        response[2] |= 0x80;
        let mut notify = query(NAME, 1, b"", 0);
        notify[2] |= 4 << 3;
        let mut two = query(NAME, 1, b"", 0);
        two[5] = 2;
        let twice = [EDNS, EDNS].concat();
        for bad in [
            response,
            notify,
            two,
            query(NAME, 1, b"x", 0),
            query(NAME, 1, &twice, 2),
            query(NAME, 1, b"", 1),
            query(b"\xc0\x0c", 1, b"", 0),
            query(
                &[b"\x3f".as_slice(), &[b'a'; 63]].concat().repeat(5),
                1,
                b"",
                0,
            ),
            b"junk".to_vec(),
        ] {
            assert_eq!(check_query(&bad, true), Err(Bad), "{bad:?}");
        }
    }

    #[test]
    fn any_and_transfers_are_refused_with_the_question() {
        for qtype in [ANY, AXFR, IXFR] {
            let msg = query(NAME, qtype, EDNS, 1);
            let Ok(Query::Refuse(reply)) = check_query(&msg, true) else {
                panic!("{qtype} passed");
            };
            assert!(reply.len() < msg.len());
            assert_eq!(&reply[..4], [0xab, 0xcd, 0x81, 0x05]);
            assert_eq!(&reply[4..12], [0, 1, 0, 0, 0, 0, 0, 0]);
        }
    }

    #[test]
    fn large_replies_are_cut_and_truncated() {
        let mut reply = query(NAME, 16, b"", 0);
        reply[2] |= 0x80;
        reply[7] = 9;
        let question = reply.len();
        reply.resize(2000, 0);
        assert_eq!(limit_response(&reply, 0).unwrap().len(), 2000);
        assert_eq!(limit_response(&reply, 4096).unwrap().len(), 2000);
        let cut = limit_response(&reply, 1232).unwrap();
        assert_eq!(cut.len(), question);
        assert_eq!(cut[2], 0x83);
        assert_eq!(&cut[4..12], [0, 1, 0, 0, 0, 0, 0, 0]);
        reply[12] = 0xc0;
        assert!(limit_response(&reply, 1232).is_none());
    }
}
