use super::*;

fn decode(input: &[u8]) -> Result<Vec<u8>, Error> {
    decode_all(input, Limits::default(), usize::MAX)
}

fn via_read(input: &[u8], chunk: usize) -> io::Result<Vec<u8>> {
    let mut d = Decoder::new(input, Limits::default());
    let mut out = Vec::new();
    let mut buf = vec![0u8; chunk];
    loop {
        let n = d.read(&mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&buf[..n]);
    }
}

/// A frame of the given blocks (header kind, size field, body), with an
/// 8-byte content size when `size` is given and a window of 1 MiB.
fn frame(blocks: &[(u32, u32, &[u8], bool)], size: Option<u64>, checksum: Option<u32>) -> Vec<u8> {
    let mut f = MAGIC.to_le_bytes().to_vec();
    let mut fhd = 0u8;
    if size.is_some() {
        fhd |= 3 << 6;
    }
    if checksum.is_some() {
        fhd |= 0x04;
    }
    f.push(fhd);
    f.push(10 << 3); // window 1 MiB
    if let Some(s) = size {
        f.extend_from_slice(&s.to_le_bytes());
    }
    for &(kind, bsize, body, last) in blocks {
        let h = u32::from(last) | (kind << 1) | (bsize << 3);
        f.extend_from_slice(&h.to_le_bytes()[..3]);
        f.extend_from_slice(body);
    }
    if let Some(c) = checksum {
        f.extend_from_slice(&c.to_le_bytes());
    }
    f
}

#[test]
fn raw_and_rle_blocks() {
    let f = frame(
        &[(0, 5, b"hello", false), (1, 3, b"!", true)],
        Some(8),
        None,
    );
    assert_eq!(decode(&f).unwrap(), b"hello!!!");
    for chunk in [1, 2, 7, 64] {
        assert_eq!(via_read(&f, chunk).unwrap(), b"hello!!!");
    }
}

#[test]
fn checksums_are_verified() {
    let mut h = xxh64::Xxh64::new();
    h.update(b"abc");
    let good = h.digest() as u32;
    let f = frame(&[(0, 3, b"abc", true)], None, Some(good));
    assert_eq!(decode(&f).unwrap(), b"abc");
    let f = frame(&[(0, 3, b"abc", true)], None, Some(good ^ 1));
    assert_eq!(decode(&f), Err(Error::Checksum));
}

#[test]
fn content_size_must_match() {
    let f = frame(&[(0, 3, b"abc", true)], Some(4), None);
    assert!(matches!(decode(&f), Err(Error::Corrupt(_))));
    // Even when the frame ends in an empty block (libzstd skips it there).
    let f = frame(&[(0, 3, b"abc", false), (0, 0, b"", true)], Some(4), None);
    assert!(matches!(decode(&f), Err(Error::Corrupt(_))));
    // A block taking the frame past its size is refused undelivered, before
    // the frame's last block.
    let f = frame(&[(0, 2, b"ab", false), (1, 9, b"x", false)], Some(4), None);
    let mut d = Decoder::new(&f, Limits::default());
    let mut buf = [0u8; 64];
    assert_eq!(d.read(&mut buf).unwrap(), 2);
    assert_eq!(
        d.read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn the_window_cap_applies_to_what_a_frame_can_need() {
    // A 1 MiB window, but 3 bytes of content: within a 1 KiB cap.
    let f = frame(&[(0, 3, b"abc", true)], Some(3), None);
    let small = Limits { max_window: 1024 };
    assert_eq!(decode_all(&f, small, 100).unwrap(), b"abc");
    let f = frame(&[(0, 3, b"abc", true)], None, None);
    assert_eq!(decode_all(&f, small, 100), Err(Error::WindowTooLarge));
}

#[test]
fn frames_and_skippable_frames_concatenate() {
    let a = frame(&[(0, 2, b"ab", true)], None, None);
    let mut skip = 0x184D_2A53u32.to_le_bytes().to_vec();
    skip.extend_from_slice(&3u32.to_le_bytes());
    skip.extend_from_slice(b"xyz");
    let b = frame(&[(1, 2, b"c", true)], None, None);
    let all = [a, skip, b].concat();
    assert_eq!(decode(&all).unwrap(), b"abcc");
}

#[test]
fn bad_frames_are_refused() {
    // Unknown magic, legacy magic, trailing garbage.
    assert_eq!(decode(b"\x00\x01\x02\x03"), Err(Error::UnknownFrame));
    assert_eq!(
        decode(&0xFD2F_B527u32.to_le_bytes()),
        Err(Error::UnknownFrame)
    );
    let mut f = frame(&[(0, 2, b"ab", true)], None, None);
    f.extend_from_slice(b"junk");
    assert_eq!(decode(&f), Err(Error::UnknownFrame));
    // Reserved header bit (once the header is whole), reserved block type.
    let mut f = frame(&[(0, 2, b"ab", true)], None, None);
    f[4] |= 0x08;
    assert!(matches!(decode(&f), Err(Error::Corrupt(_))));
    assert_eq!(decode(&f[..5]), Err(Error::Truncated));
    let f = frame(&[(3, 2, b"ab", true)], None, None);
    assert!(matches!(decode(&f), Err(Error::Corrupt(_))));
    // A dictionary.
    let mut f = MAGIC.to_le_bytes().to_vec();
    f.extend_from_slice(&[0x01, 10 << 3, 7]);
    assert_eq!(decode(&f), Err(Error::Dictionary));
    // A window over the limit: 1 << 31 is refused, before any allocation.
    let mut f = MAGIC.to_le_bytes().to_vec();
    f.extend_from_slice(&[0x00, 21 << 3]);
    assert_eq!(decode(&f), Err(Error::WindowTooLarge));
}

#[test]
fn truncation_is_reported_as_such() {
    // No input, or part of a magic number, is a truncated frame (libzstd);
    // bytes no frame can start with are not.
    assert_eq!(decode(b""), Err(Error::Truncated));
    assert_eq!(decode(&MAGIC.to_le_bytes()[..3]), Err(Error::Truncated));
    assert_eq!(decode(b"\x5F\x2A"), Err(Error::Truncated));
    assert_eq!(decode(b"\x28\x00"), Err(Error::UnknownFrame));
    let f = frame(&[(0, 5, b"hello", false), (1, 3, b"!", true)], None, None);
    for cut in 1..f.len() {
        match decode(&f[..cut]) {
            Err(Error::Truncated) => {}
            other => panic!("cut at {cut}: {other:?}"),
        }
        // Through Read: what arrived first, then UnexpectedEof.
        let err = via_read(&f[..cut], 4).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "cut at {cut}");
    }
    // A raw block is delivered as far as it arrived.
    let mut d = Decoder::new(&f[..f.len() - 6], Limits::default());
    let mut buf = [0u8; 16];
    let n = d.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"hel");
}

#[test]
fn blocks_may_not_exceed_the_window() {
    // A single-segment frame of 4 bytes cannot hold a block of 5.
    let mut f = MAGIC.to_le_bytes().to_vec();
    f.extend_from_slice(&[0x20, 4]); // single segment, 1-byte size 4
    let h = 1u32 | (5 << 3);
    f.extend_from_slice(&h.to_le_bytes()[..3]);
    f.extend_from_slice(b"hello");
    assert!(matches!(decode(&f), Err(Error::Corrupt(_))));
}

/// Text, repetitive and random data of a few sizes.
fn corpus() -> Vec<Vec<u8>> {
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut rand = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let text = b"POST /api/v1/orders HTTP/1.1 {\"customer\":\"alice\",\"items\":[1,2,3],\"note\":\"please call before the weekend\"} ".repeat(400);
    let mut out = vec![
        Vec::new(),
        b"a".to_vec(),
        b"abcabcabcabc".to_vec(),
        vec![0u8; 300_000],
    ];
    for len in [17, 1000, 70_000, 300_000] {
        out.push(text[..len.min(text.len())].to_vec());
        out.push((0..len).map(|_| rand() as u8).collect());
        out.push((0..len).map(|_| b"ACGT"[(rand() % 4) as usize]).collect());
    }
    out
}

#[test]
fn round_trips_through_the_reference_encoder() {
    for data in corpus() {
        for level in [-5, 1, 3, 9, 19, 22] {
            for checksum in [false, true] {
                let mut enc = zstd::stream::Encoder::new(Vec::new(), level).unwrap();
                enc.include_checksum(checksum).unwrap();
                enc.set_pledged_src_size(Some(data.len() as u64)).unwrap();
                std::io::Write::write_all(&mut enc, &data).unwrap();
                let c = enc.finish().unwrap();
                let got = decode(&c).unwrap_or_else(|e| {
                    panic!("len {} level {level} checksum {checksum}: {e}", data.len())
                });
                assert!(got == data, "len {} level {level}", data.len());
                assert!(via_read(&c, 777).unwrap() == data);
            }
        }
    }
}

#[test]
fn small_windows_and_long_distance_matching() {
    let data = corpus().swap_remove(7);
    for wlog in [10, 12, 17, 20] {
        let mut enc = zstd::stream::Encoder::new(Vec::new(), 19).unwrap();
        enc.window_log(wlog).unwrap();
        enc.long_distance_matching(wlog >= 17).unwrap();
        std::io::Write::write_all(&mut enc, &data).unwrap();
        let c = enc.finish().unwrap();
        assert!(decode(&c).unwrap() == data, "wlog {wlog}");
    }
}

#[test]
fn output_is_bounded_while_decoding() {
    let data = vec![b'x'; 1 << 20];
    let c = zstd::encode_all(&data[..], 3).unwrap();
    assert!(c.len() < 200);
    assert_eq!(
        decode_all(&c, Limits::default(), 1000),
        Err(Error::TooLarge)
    );
    // A window above the limit is refused up front.
    let limits = Limits {
        max_window: 1 << 10,
    };
    let mut enc = zstd::stream::Encoder::new(Vec::new(), 3).unwrap();
    enc.window_log(20).unwrap();
    enc.set_pledged_src_size(None).unwrap();
    std::io::Write::write_all(&mut enc, &data).unwrap();
    let c = enc.finish().unwrap();
    assert_eq!(
        decode_all(&c, limits, usize::MAX),
        Err(Error::WindowTooLarge)
    );
}
