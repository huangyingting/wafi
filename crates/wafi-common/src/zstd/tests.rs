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
fn an_empty_compressed_block_is_refused() {
    // With a content size the frame fits, libzstd decodes in one pass and
    // refuses it; streaming, 1.5.7 skips it (#204).
    let refused = Error::Corrupt("compressed block under 2 bytes");
    for size in [None, Some(1)] {
        for last in [false, true] {
            let mut blocks: Vec<(u32, u32, &[u8], bool)> =
                vec![(0, 1, b"a", false), (2, 0, b"", last)];
            if !last {
                blocks.push((0, 0, b"", true));
            }
            let f = frame(&blocks, size, None);
            assert_eq!(decode(&f), Err(refused.clone()), "{size:?} {last}");
            for chunk in [1, 64] {
                let e = via_read(&f, chunk).unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::InvalidData);
            }
        }
    }
}

#[test]
fn an_rle_block_in_an_empty_frame_is_refused() {
    // Single segment, content size 0: the block maximum is 0 (RFC 8878
    // §3.1.1.2.4), and an RLE block takes one byte (#204).
    let mut f = MAGIC.to_le_bytes().to_vec();
    f.extend_from_slice(&[0x20, 0]);
    let empty_raw = [&f[..], &[1, 0, 0]].concat();
    assert_eq!(decode(&empty_raw).unwrap(), b"");
    f.extend_from_slice(&[3, 0, 0, 0]);
    assert_eq!(
        decode(&f),
        Err(Error::Corrupt("RLE block in an empty frame"))
    );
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

#[test]
fn impossible_sequence_count_and_short_literals_header_are_rejected_upfront() {
    // 15-byte zstd frame: magic (4B), FHD=0x20 (single segment, 1B FCS=1),
    // compressed block header (last=1, type=2, size=6 -> 0x35 0x00 0x00),
    // 1-byte raw literals (0x08 0x61), then 3-byte sequence count = 0xFFFF + 0x7F00 = 98,047
    // with 1-byte RLE mode byte (0x54). Count > block_max / 3 must be rejected immediately.
    let bomb: [u8; 15] = [
        0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x01, 0x35, 0x00, 0x00, 0x08, 0x61, 0xff, 0xff, 0xff, 0x54,
    ];
    assert!(matches!(
        decode_all(&bomb, Limits::default(), 1024),
        Err(Error::Corrupt(_))
    ));
    // Same sequence-count bomb with a 128 KiB window (count 98,047 > 131,072 / 3 = 43,690).
    let mut big_window_bomb = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x38];
    // Compressed block of 7 bytes: 2B raw literals (len 1: 'a') + 3B count=98,047 + 1B modes + 1B bits.
    let block = [0x08, b'a', 0xff, 0xff, 0xff, 0x54, 0x01];
    let hdr = ((block.len() as u32) << 3) | (2 << 1) | 1;
    big_window_bomb.extend_from_slice(&hdr.to_le_bytes()[..3]);
    big_window_bomb.extend_from_slice(&block);
    assert!(matches!(
        decode_all(&big_window_bomb, Limits::default(), 256 * 1024),
        Err(Error::Corrupt(_))
    ));

    // Truncated 1-byte format-1 raw literals header inside a 1-byte compressed block.
    let mut short_lit = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x01];
    let hdr = (1u32 << 3) | (2 << 1) | 1;
    short_lit.extend_from_slice(&hdr.to_le_bytes()[..3]);
    short_lit.push(0x04); // kind=0 (Raw), format=1 (needs 2 bytes)
    assert!(matches!(
        decode_all(&short_lit, Limits::default(), 1024),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn zero_output_huffman_block_bomb_is_rejected() {
    // 15-byte log=12 zero-output compressed block repeated 100 times:
    // must be rejected promptly rather than rebuilding 100 Huffman tables for 0 bytes.
    let zero_block_log12: [u8; 15] = [
        0x64, 0x00, 0x00, 0x02, 0x00, 0x02, 0x8b, 0x11, 0x23, 0x45, 0x67, 0x89, 0xab, 0x01, 0x00,
    ];
    let mut bomb = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00];
    for _ in 0..100 {
        bomb.extend_from_slice(&zero_block_log12);
    }
    // Final empty raw block (last=1, type=0, size=0).
    bomb.extend_from_slice(&[0x01, 0x00, 0x00]);
    assert!(matches!(
        decode_all(&bomb, Limits::default(), 1024),
        Err(Error::Corrupt(_))
    ));

    // A normal empty zstd frame still decodes cleanly to empty bytes.
    let empty = zstd::encode_all(&[][..], 3).unwrap();
    assert_eq!(decode_all(&empty, Limits::default(), 1024), Ok(Vec::new()));

    // Pass-38 Alert #7: 3-byte-output FSE sequence table churn bomb (16 B/block,
    // rebuilding LL/OF/ML FSE tables every block) must be rejected by table_work.
    let fse_churn_block: [u8; 16] = [
        0x6c, 0x00, 0x00, 0x00, 0x01, 0xa8, 0xf4, 0x3f, 0xf3, 0x1f, 0xf4, 0x3f, 0x00, 0x00, 0x00,
        0x04,
    ];
    let mut fse_bomb = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00];
    // 8-byte raw seed block (last=0, type=0, size=8).
    fse_bomb.extend_from_slice(&[0x40, 0x00, 0x00]);
    fse_bomb.extend_from_slice(b"12345678");
    for _ in 0..200 {
        fse_bomb.extend_from_slice(&fse_churn_block);
    }
    fse_bomb.extend_from_slice(&[0x01, 0x00, 0x00]);
    assert!(matches!(
        decode_all(&fse_bomb, Limits::default(), 1 << 20),
        Err(Error::Corrupt(_))
    ));

    // Pass-38 Alert #11: RLE prefix + concatenated single-block zero-output
    // Huffman frames interleaved with 1-byte raw blocks must still be rejected.
    let mut rle_huf = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00];
    // 128 KiB RLE block (last=1, type=1, size=131072 -> header = (131072<<3)|3).
    let rle_hdr = (131_072u32 << 3) | (1 << 1) | 1;
    rle_huf.extend_from_slice(&rle_hdr.to_le_bytes()[..3]);
    rle_huf.push(b'A');
    // 1-block zero-output log=12 Huffman frame (last=1: 0x65 instead of 0x64).
    let mut zero_frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00];
    let mut last_zero = zero_block_log12;
    last_zero[0] |= 1;
    zero_frame.extend_from_slice(&last_zero);
    // 1-byte raw frame (cannot pay down leaky-bucket empty_steps or mint table budget).
    let one_byte_frame = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00, 0x09, 0x00, 0x00, b'x'];
    for i in 0..80 {
        rle_huf.extend_from_slice(&zero_frame);
        if i % 32 == 31 {
            rle_huf.extend_from_slice(&one_byte_frame);
        }
    }
    assert!(matches!(
        decode_all(&rle_huf, Limits::default(), 1 << 20),
        Err(Error::Corrupt(_))
    ));

    // Pass-39 Alert #8: An 8-byte `kind == 2` compressed block with 128 KiB
    // RLE literals (`kind=1, format=3, size=131072`) + 0 sequences must NOT
    // mint table_budget from decompressed output or reset empty_steps.
    let rle_lit_block: [u8; 8] = [
        // Block hdr: last=0, kind=2 (compressed), size=5 -> (5<<3)|4 = 0x2c
        0x2c, 0x00, 0x00,
        // Literals hdr: kind=1 (RLE), format=3 (20-bit size=131071=0x1FFFF):
        // lhc = (0x1FFFF << 4) | (3 << 2) | 1 = 0x1FFFFD -> [0xFD, 0xFF, 0x1F]
        0xfd, 0xff, 0x1f, b'A', // 0 sequences
        0x00,
    ];
    let mut alert8 = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x38];
    alert8.extend_from_slice(&rle_lit_block);
    // Single block + 50 zero-output log=12 Huffman rebuilds (exceeds 32 * compressed_in + 65536).
    for _ in 0..50 {
        alert8.extend_from_slice(&zero_block_log12);
    }
    alert8.extend_from_slice(&[0x01, 0x00, 0x00]);
    assert!(matches!(
        decode_all(&alert8, Limits::default(), 1 << 20),
        Err(Error::Corrupt("excessive table churn"))
    ));

    // Pass-39 Alert #8b: Interleaving 8-byte RLE-literals blocks with 0-output
    // blocks must NOT reset `empty_steps` (payload_in = 5 < 16).
    let empty_comp_block: [u8; 5] = [0x14, 0x00, 0x00, 0x00, 0x00]; // kind=2, size=2, 0 raw lit, 0 seq
    let mut alert8b = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x38];
    for _ in 0..80 {
        alert8b.extend_from_slice(&empty_comp_block);
        alert8b.extend_from_slice(&rle_lit_block);
    }
    alert8b.extend_from_slice(&[0x01, 0x00, 0x00]);
    assert!(matches!(
        decode_all(&alert8b, Limits::default(), 16 << 20),
        Err(Error::Corrupt("too many empty blocks"))
    ));

    // Pass-39 Alert #9: Tiny `fse_weights` Huffman rebuilds (`log=5, norm=[31,-1]`,
    // small `huf_log = 1`, emitting 1 literal byte per block to bypass empty_steps)
    // must charge full fixed/linear work and hit `excessive table churn`.
    // Build a valid 1-literal block using FSE-compressed Huffman weights (`norm=[31,-1]`).
    // ncount = [0xE0, 0x03]; backward FSE stream with s1=31 (emits w=1, reads 5 bits->s1=0),
    // s2=0 (emits w=0, reads 1 bit->s2=30) -> decodes many 0 weights + single 1 weight
    // (total = 1, implied last weight = 1 -> valid log=1 Huffman tree!).
    // 10 initial state bits: s1=31 (11111), s2=0 (00000) -> 0b1_11111_00000 = 0x07E0 -> [0xE0, 0x07] (only 2 weights, still charges 256+32+256+2=546 work!).
    let fse_huf_payload: [u8; 10] = [
        // Compressed literals: kind=2, format=0 (10-bit size=1, 10-bit csize=6):
        // lhc = (6 << 14) | (1 << 4) | 2 = 0x018012 -> [0x12, 0x80, 0x01]
        0x12, 0x80, 0x01,
        // Huffman tree: header = 4 (< 128 => FSE weights of 4 bytes: ncount [0xE0, 0x03] + 2B stream [0xE0, 0x07])
        0x04, 0xe0, 0x03, 0xe0, 0x07,
        // 1-byte Huffman literal stream for 1 symbol (1 bit '0' + start marker '1' = 0x02)
        0x02, // 0 sequences
        0x00,
    ];
    let mut one_fse_block = Vec::with_capacity(3 + fse_huf_payload.len());
    let hdr = ((fse_huf_payload.len() as u32) << 3) | (2 << 1);
    one_fse_block.extend_from_slice(&hdr.to_le_bytes()[..3]);
    one_fse_block.extend_from_slice(&fse_huf_payload);
    // Verify a single block is valid zstd!
    let mut single = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00];
    let mut single_blk = one_fse_block.clone();
    single_blk[0] |= 1;
    single.extend_from_slice(&single_blk);
    assert_eq!(
        decode_all(&single, Limits::default(), 1024).unwrap().len(),
        1
    );
    // Repeating 400 times (~5.2 KiB input) must hit `excessive table churn`.
    let mut alert9 = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00];
    for _ in 0..400 {
        alert9.extend_from_slice(&one_fse_block);
    }
    alert9.extend_from_slice(&[0x01, 0x00, 0x00]);
    assert!(matches!(
        decode_all(&alert9, Limits::default(), 1 << 20),
        Err(Error::Corrupt("excessive table churn"))
    ));
}
