//! Systematic adversarial, combinatorial, and deterministic-fuzz security
//! invariant tests for `wafi-common`.
//!
//! Covers foundational parsers and data structures that handle untrusted input:
//! - Tar / ustar / GNU / PAX archive parsing (overflows, sparse refusal,
//!   orphaned extension headers, `MAX_META` cap, deterministic wire fuzzing)
//! - Unicode normalization (`nfc`/`nfd`/`nfkc`/`skeleton`) & IDNA/Punycode
//!   (idempotence, combining-mark floods, confusables, bidi/joiner/DNS bounds)
//! - S3-FIFO `Cache` cache (capacity/weight bounds under adversarial weights,
//!   TTL expiry/refresh consistency, concurrent multi-thread stress)
//! - YAML, ECMA-262 regex checker, form/base64/hex/percent codecs, and
//!   constant-time comparison (`ct_eq`) / RFC 9110 `bearer_token` invariants

use std::io::Read;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use wafi_common::cache::Cache;
use wafi_common::idna::{self, Options as IdnaOptions};
use wafi_common::tar::{Archive, Kind};
use wafi_common::{base64, ecma_regex, form, hex, percent, unicode, util, yaml};

/// Small deterministic PRNG (xorshift64*) for reproducible adversarial fuzzing.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }
}

/// Build a valid 512-byte ustar header block with correct checksum.
fn build_tar_header(name: &[u8], typeflag: u8, size: u64, linkname: &[u8]) -> [u8; 512] {
    let mut blk = [0u8; 512];
    let n = name.len().min(100);
    blk[..n].copy_from_slice(&name[..n]);
    blk[100..107].copy_from_slice(b"0000644");
    blk[108..115].copy_from_slice(b"0000000");
    blk[116..123].copy_from_slice(b"0000000");
    let size_oct = format!("{size:011o}");
    blk[124..135].copy_from_slice(&size_oct.as_bytes()[..11]);
    blk[136..147].copy_from_slice(b"00000000000");
    blk[148..156].fill(b' ');
    blk[156] = typeflag;
    let l = linkname.len().min(100);
    blk[157..157 + l].copy_from_slice(&linkname[..l]);
    blk[257..263].copy_from_slice(b"ustar\0");
    blk[263..265].copy_from_slice(b"00");
    finalize_tar_checksum(&mut blk);
    blk
}

fn finalize_tar_checksum(blk: &mut [u8; 512]) {
    blk[148..156].fill(b' ');
    let sum: u32 = blk.iter().map(|&b| u32::from(b)).sum();
    let cksum = format!("{sum:06o}\0 ");
    blk[148..156].copy_from_slice(cksum.as_bytes());
}

fn append_tar_entry(archive: &mut Vec<u8>, header: [u8; 512], data: &[u8]) {
    archive.extend_from_slice(&header);
    archive.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        archive.resize(archive.len() + (512 - rem), 0);
    }
}

/// 1. Tar/PAX security invariants: signed octal rejection, sparse rejection,
///    orphaned extension headers, base-256 overflow, oversized PAX metadata,
///    PAX/GNU override precedence, and deterministic wire mutation fuzzing.
#[test]
fn tar_archive_adversarial_and_fuzz_invariants() {
    // (a) Signed octal size (`-0000000001` or `+0000000001`) must fail closed.
    for bad_size in [b"-0000000001" as &[u8], b"+0000000001", b"00000000089"] {
        let mut hdr = build_tar_header(b"evil.txt", b'0', 0, b"");
        hdr[124..135].copy_from_slice(bad_size);
        finalize_tar_checksum(&mut hdr);
        let mut buf = Vec::new();
        append_tar_entry(&mut buf, hdr, b"");
        let mut ar = Archive::new(buf.as_slice());
        assert!(
            ar.next_entry().is_err(),
            "tar must reject hostile octal size {:?}",
            String::from_utf8_lossy(bad_size)
        );
    }

    // (b) GNU base-256 overflow / negative base-256 size must fail closed.
    for bad_b256 in [
        // Negative two's complement base-256 (0xff prefix).
        [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ],
        // Positive base-256 overflowing u64 (high bits set in bytes 1..4).
        [
            0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        ],
    ] {
        let mut hdr = build_tar_header(b"b256.txt", b'0', 0, b"");
        hdr[124..136].copy_from_slice(&bad_b256);
        finalize_tar_checksum(&mut hdr);
        let mut ar = Archive::new(hdr.as_slice());
        assert!(
            ar.next_entry().is_err(),
            "tar must reject hostile base-256 size {bad_b256:02x?}"
        );
    }

    // (c) GNU sparse entry (`S`) must be refused.
    {
        let hdr = build_tar_header(b"sparse.bin", b'S', 0, b"");
        let mut ar = Archive::new(hdr.as_slice());
        assert!(ar.next_entry().is_err(), "GNU sparse entry must be refused");
    }

    // (d) Orphaned PAX extended header (`x`) or GNU long name (`L`) at EOF must fail.
    for ext_flag in *b"xLK" {
        let payload = b"11 path=a\n";
        let hdr = build_tar_header(b"PaxHeader", ext_flag, payload.len() as u64, b"");
        let mut buf = Vec::new();
        append_tar_entry(&mut buf, hdr, payload);
        buf.extend_from_slice(&[0u8; 1024]); // EOF block with no following entry
        let mut ar = Archive::new(buf.as_slice());
        assert!(
            ar.next_entry().is_err(),
            "orphaned extension header flag={} must fail closed",
            ext_flag as char
        );
    }

    // (e) Oversized PAX/GNU metadata (> MAX_META = 1 MiB) must fail without allocating huge RAM.
    {
        let hdr = build_tar_header(b"HugePax", b'x', 2 * 1024 * 1024, b"");
        let mut ar = Archive::new(hdr.as_slice());
        assert!(
            ar.next_entry().is_err(),
            "PAX metadata exceeding MAX_META must be rejected"
        );
    }

    // (f) PAX `size` override exceeding remaining input must error on read, not silently truncate.
    {
        let pax_rec = b"15 size=999999\n";
        let pax_hdr = build_tar_header(b"PaxHeader", b'x', pax_rec.len() as u64, b"");
        let file_hdr = build_tar_header(b"small.txt", b'0', 4, b"");
        let mut buf = Vec::new();
        append_tar_entry(&mut buf, pax_hdr, pax_rec);
        append_tar_entry(&mut buf, file_hdr, b"abcd");
        let mut ar = Archive::new(buf.as_slice());
        let entry = ar.next_entry().expect("entry header parses").unwrap();
        assert_eq!(entry.size, 999_999);
        assert_eq!(entry.kind, Kind::Regular);
        let mut out = Vec::new();
        let read_res = ar.data().read_to_end(&mut out);
        // Either data() errors with UnexpectedEof or next_entry() rejects truncated stream.
        let truncated_caught = read_res.is_err() || ar.next_entry().is_err();
        assert!(
            truncated_caught,
            "truncated PAX-sized entry must fail closed"
        );
    }

    // (g) Deterministic fuzzing: 250 mutated/random tar byte buffers must never panic.
    let mut rng = Rng::new(0x7a21_0001_5e57_c0de);
    let mut valid_seed = Vec::new();
    let pax_body = b"18 path=dir/file\n";
    append_tar_entry(
        &mut valid_seed,
        build_tar_header(b"pax", b'x', pax_body.len() as u64, b""),
        pax_body,
    );
    append_tar_entry(
        &mut valid_seed,
        build_tar_header(b"file", b'0', 5, b""),
        b"hello",
    );
    valid_seed.resize(valid_seed.len() + 1024, 0);

    for case in 0..250 {
        let mut buf = if case % 3 == 0 {
            let len = rng.range(2048);
            rng.bytes(len)
        } else {
            let mut m = valid_seed.clone();
            let flips = 1 + rng.range(16);
            for _ in 0..flips {
                let idx = rng.range(m.len());
                m[idx] ^= (1 + rng.range(255)) as u8;
            }
            if case % 5 == 0 {
                // Recompute first block checksum so parser proceeds deeper into mutated fields.
                if m.len() >= 512 {
                    let mut blk = [0u8; 512];
                    blk.copy_from_slice(&m[..512]);
                    finalize_tar_checksum(&mut blk);
                    m[..512].copy_from_slice(&blk);
                }
            }
            m
        };
        let mut ar = Archive::new(buf.as_slice());
        for _ in 0..32 {
            match ar.next_entry() {
                Ok(Some(entry)) => {
                    if entry.size <= 65_536 {
                        let mut sink = Vec::new();
                        let _ = ar.data().read_to_end(&mut sink);
                    } else {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
        buf.clear();
    }
}

/// 2. Unicode normalization (`nfc`/`nfd`/`nfkc`/`skeleton`) & IDNA/Punycode
///    invariants: idempotence, homoglyph folding, combining-mark floods,
///    Punycode overflow bounds, and deterministic random-Unicode fuzzing.
#[test]
fn unicode_and_idna_security_invariants() {
    // (a) Confusable equivalence: ASCII identifiers vs Cyrillic/Greek/Fullwidth/Math homoglyphs.
    let pairs = [
        ("admin", "\u{0430}dmin"),          // Cyrillic а
        ("paypal", "p\u{0430}yp\u{0430}l"), // Cyrillic а
        ("ignore", "\u{FF49}\u{FF47}\u{FF4E}\u{FF4F}\u{FF52}\u{FF45}"), // Fullwidth
        (
            "system",
            "\u{1D42C}\u{1D432}\u{1D42C}\u{1D42D}\u{1D41E}\u{1D426}",
        ), // Math bold
        ("scope", "\u{0455}\u{0441}\u{043E}\u{0440}\u{0435}"), // Cyrillic ѕсоре
    ];
    for (ascii, spoof) in pairs {
        assert_eq!(
            unicode::skeleton(ascii),
            unicode::skeleton(spoof),
            "UTS #39 skeleton must fold confusable {spoof:?} to {ascii:?}"
        );
    }

    // (b) Combining-mark flood must remain bounded and idempotent under nfc/nfd/nfkc/skeleton.
    let mut flood = String::from("a");
    for _ in 0..512 {
        flood.push('\u{0301}'); // COMBINING ACUTE ACCENT
    }
    let nfc1 = unicode::nfc(&flood);
    assert_eq!(unicode::nfc(&nfc1), nfc1, "nfc must be idempotent");
    assert!(unicode::is_nfc(&nfc1), "is_nfc must agree with nfc");
    let nfkc1 = unicode::nfkc(&flood);
    assert_eq!(unicode::nfkc(&nfkc1), nfkc1, "nfkc must be idempotent");
    let skel1 = unicode::skeleton(&flood);
    assert_eq!(
        unicode::skeleton(&skel1),
        skel1,
        "skeleton must be idempotent"
    );

    // (c) Deterministic random Unicode codepoint streams: idempotence + zero panics.
    let mut rng = Rng::new(0x0001_c0de_f00d_beef);
    for _ in 0..200 {
        let len = 1 + rng.range(48);
        let mut s = String::new();
        for _ in 0..len {
            let raw = (rng.next_u64() as u32) % 0x11_0000;
            if let Some(ch) = char::from_u32(raw) {
                s.push(ch);
            }
        }
        let nfc1 = unicode::nfc(&s);
        assert_eq!(unicode::nfc(&nfc1), nfc1, "nfc idempotence failed");
        assert!(unicode::is_nfc(&nfc1), "is_nfc disagreement on nfc output");
        let nfd1 = unicode::nfd(&s);
        assert_eq!(unicode::nfd(&nfd1), nfd1, "nfd idempotence failed");
        let nfkc1 = unicode::nfkc(&s);
        assert_eq!(unicode::nfkc(&nfkc1), nfkc1, "nfkc idempotence failed");
        let sk1 = unicode::skeleton(&s);
        assert_eq!(unicode::skeleton(&sk1), sk1, "skeleton idempotence failed");
    }

    // (d) Hostile IDNA & Punycode labels must fail closed without panic or quadratic DoS.
    let opts = IdnaOptions::default();
    let overlong_puny = format!("xn--{}", "a".repeat(3000));
    let overlong_label = format!("{}.example.com", "a".repeat(64));
    let overlong_domain = format!("{}.com", "a123456789.".repeat(30));
    let hostile_domains: Vec<&str> = vec![
        &overlong_puny,
        &overlong_label,
        &overlong_domain,
        "xn--999999999999999999999999999",
        "xn---invalid",
        "-leading.example.com",
        "trailing-.example.com",
        "bad\0null.example.com",
        "bad\r\n.example.com",
        "bad space.example.com",
        "..",
        ".example.com",
    ];
    for dom in hostile_domains {
        assert!(
            idna::to_ascii(dom, opts).is_err(),
            "IDNA to_ascii must reject hostile domain {dom:?}"
        );
        assert!(
            !idna::hostname(dom, true),
            "hostname(idna=true) must reject {dom:?}"
        );
        assert!(
            !idna::idn_hostname(dom),
            "idn_hostname() must reject {dom:?}"
        );
    }
    // CheckHyphens (RFC 5891 §4.2.3.1): `--` in positions 3-4 is forbidden in IDNA labels.
    assert!(idna::to_ascii("ex--ample.com", opts).is_err());
    assert!(!idna::valid_u_label("ex--ample"));
    assert!(
        idna::punycode::decode(&"a".repeat(2500)).is_none(),
        "punycode::decode must refuse inputs above MAX_DECODE"
    );
}

/// 3. S3-FIFO `Cache` invariants: weight never exceeds capacity under adversarial
///    weights, oversized values are not retained, TTL expires accurately, and
///    concurrent readers/writers never deadlock or violate capacity bounds.
#[test]
fn lru_capacity_ttl_and_concurrency_invariants() {
    let cap = 1024u64;
    let cache: Arc<Cache<String, Vec<u8>>> = Arc::new(Cache::new(cap));

    // (a) Oversized entry (> capacity) must never be retained or corrupt total weight.
    cache.insert("huge".into(), vec![0u8; 2048], 2048, None);
    assert!(cache.get("huge").is_none());
    assert!(cache.weight() <= cap);
    cache.insert("u64max".into(), vec![], u64::MAX, None);
    assert!(cache.get("u64max").is_none());
    assert!(cache.weight() <= cap);

    // (b) Flooding with varying weights (including 0-weight and exact-cap) respects capacity.
    for i in 0..500u64 {
        let w = match i % 5 {
            0 => 0,
            1 => 1,
            2 => 128,
            3 => 512,
            _ => cap,
        };
        cache.insert(format!("k{i}"), vec![1u8; (w as usize).min(64)], w, None);
        assert!(
            cache.weight() <= cap,
            "weight {} exceeded capacity {cap} after insert {i}",
            cache.weight()
        );
    }

    // (c) TTL expiry and huge-TTL overflow safety.
    let ttl_cache: Cache<String, u32> = Cache::new(1024);
    ttl_cache.insert("short".into(), 1, 8, Some(Duration::from_millis(20)));
    ttl_cache.insert("huge_ttl".into(), 2, 8, Some(Duration::MAX));
    assert_eq!(ttl_cache.get("short"), Some(1));
    assert_eq!(ttl_cache.get("huge_ttl"), Some(2));
    thread::sleep(Duration::from_millis(45));
    assert_eq!(
        ttl_cache.get("short"),
        None,
        "expired LRU entry must not be returned"
    );
    assert_eq!(
        ttl_cache.get("huge_ttl"),
        Some(2),
        "Duration::MAX TTL must not wrap or expire prematurely"
    );

    // (d) Overwriting an existing key refreshes its TTL (prevents active-key TTL starvation).
    ttl_cache.insert("refresh".into(), 10, 8, Some(Duration::from_millis(50)));
    thread::sleep(Duration::from_millis(30));
    ttl_cache.insert("refresh".into(), 20, 8, Some(Duration::from_millis(80)));
    thread::sleep(Duration::from_millis(35));
    assert_eq!(
        ttl_cache.get("refresh"),
        Some(20),
        "re-inserting active key must refresh TTL"
    );

    // (e) Multi-threaded concurrent stress must keep weight <= capacity once quiescent.
    let shared: Arc<Cache<u64, u64>> = Arc::new(Cache::new(4096));
    let mut handles = Vec::new();
    for t in 0..6u64 {
        let c = shared.clone();
        handles.push(thread::spawn(move || {
            for i in 0..600u64 {
                let k = (t * 97 + i) % 300;
                c.insert(k, i, 64 + (i % 192), Some(Duration::from_millis(50)));
                let _ = c.get(&k);
                if i % 100 == 0 {
                    c.retain(|k, _| k % 2 == 0);
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("LRU worker thread panicked");
    }
    assert!(
        shared.weight() <= 4096,
        "post-concurrency LRU weight {} exceeded capacity 4096",
        shared.weight()
    );
}

/// 4. YAML, ECMA-262 regex checker, form/base64/hex/percent codecs, and
///    `bearer_token` / `bearer_matches` / `ct_eq` adversarial invariants.
#[test]
fn yaml_regex_codecs_and_bearer_invariants() {
    // (a) YAML deep nesting & alias/anchor bombs must fail closed without stack overflow.
    let deep_seq = "[".repeat(500) + &"]".repeat(500);
    assert!(
        yaml::to_json(&deep_seq).is_err(),
        "deeply nested YAML must be rejected"
    );
    let deep_map = "{a: ".repeat(500) + "1" + &"}".repeat(500);
    assert!(
        yaml::to_json(&deep_map).is_err(),
        "deeply nested YAML mapping must be rejected"
    );
    // Billion-laughs style YAML alias bomb.
    let alias_bomb = "\
a: &a [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]
";
    assert!(
        yaml::to_json(alias_bomb).is_err(),
        "YAML alias bomb must be rejected"
    );

    // (b) ECMA-262 regex validator must handle deep groups / malformed escapes without panic.
    let deep_re = "(".repeat(256) + "a" + &")".repeat(256);
    let _ = ecma_regex::check(&deep_re);
    for bad in ["[", "(", "\\", "(?P<x>a)", "a{5,2}", "a{1,2}{3,4}", "*"] {
        assert!(!ecma_regex::is_valid(bad), "regex {bad:?} must be invalid");
    }

    // (c) Deterministic codec fuzzing: base64, hex, percent, form, yaml must never panic.
    let mut rng = Rng::new(0x00c0_dec5_1234_5678);
    for _ in 0..300 {
        let len = rng.range(256);
        let raw = rng.bytes(len);
        let _ = base64::decode(&raw);
        let _ = hex::decode(&raw);
        let _ = percent::decode(&raw);
        let _ = form::from_bytes::<Vec<(String, String)>>(&raw);
        if let Ok(s) = std::str::from_utf8(&raw) {
            let _ = yaml::to_json(s);
            let _ = ecma_regex::check(s);
        }
    }

    // (d) RFC 9110 `bearer_token` & `bearer_matches` fail-closed invariants.
    assert!(!util::bearer_matches(Some("Bearer "), ""));
    assert!(!util::bearer_matches(Some("Bearer secret"), ""));
    assert!(!util::bearer_matches(None, "secret"));
    for valid_hdr in [
        "Bearer secret",
        "bearer secret",
        "BEARER secret",
        "bEaReR\t secret",
        "  Bearer   secret  ",
    ] {
        assert_eq!(
            util::bearer_token(valid_hdr),
            Some("secret"),
            "{valid_hdr:?}"
        );
        assert!(
            util::bearer_matches(Some(valid_hdr), "secret"),
            "{valid_hdr:?}"
        );
    }
    for invalid_hdr in [
        "",
        "Bearer",
        "Bearer ",
        "Bearer\t\t",
        "Basic secret",
        "BearerX secret",
        "XBearer secret",
        "Bearer secret\r\nextra",
    ] {
        assert!(
            !util::bearer_matches(Some(invalid_hdr), "secret"),
            "hostile header {invalid_hdr:?} must not match"
        );
    }

    // (e) `ct_eq` across all SIMD/word/tail boundary lengths (0..130 bytes).
    for len in 0..=130usize {
        let a: Vec<u8> = (0..len)
            .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
            .collect();
        let b = a.clone();
        assert!(util::ct_eq(&a, &b), "ct_eq equal failed at len={len}");
        if len > 0 {
            for pos in [0, len / 2, len - 1] {
                let mut diff = a.clone();
                diff[pos] ^= 1;
                assert!(
                    !util::ct_eq(&a, &diff),
                    "ct_eq failed to detect 1-bit flip at len={len}, pos={pos}"
                );
            }
        }
        let mut longer = a.clone();
        longer.push(0);
        assert!(
            !util::ct_eq(&a, &longer),
            "ct_eq length mismatch at len={len}"
        );
    }
}

/// 5. `MultiLiteral` memory-bound, duplicate-suffix, and DFA/NFA equivalence invariants:
///    - Duplicate patterns + many distinct suffix-sharing patterns must stay O(N) in memory
///      (never triggering quadratic output flattening or u32 offset wraparound).
///    - `output()` must preserve longest-first, order-given ordering across dictionary-suffix
///      chains, and DFA vs NFA (`budget = 0`, `1024`, `usize::MAX`) must agree identically.
#[test]
fn multi_literal_memory_bound_duplicate_suffix_and_dfa_nfa_equivalence_invariants() {
    use wafi_common::multi_literal::MultiLiteral;

    // (a) Adversarial quadratic-amplification payload: 20_000 copies of "a"/"A"
    //     plus 20_000 distinct 5-byte phrases ending in "a". Previously allocated
    //     ~1.60 GB in `output_ids`; with dictionary-suffix links it stays strictly O(N).
    let mut patterns: Vec<String> = Vec::with_capacity(40_000);
    for i in 0..20_000usize {
        patterns.push(if i % 2 == 0 {
            "a".to_string()
        } else {
            "A".to_string()
        });
    }
    for i in 0..20_000usize {
        patterns.push(format!("{i:05}a"));
    }
    let m = MultiLiteral::with_budget(&patterns, true, 1 << 20);
    assert!(
        m.memory_usage() < 8 << 20,
        "MultiLiteral memory blew up on duplicate+suffix patterns: {} bytes",
        m.memory_usage()
    );
    assert_eq!(m.find(b"xx00042A"), Some(20_042));
    assert_eq!(m.find(b"xxA"), Some(0));
    let all = m.find_all(b"00042a");
    assert_eq!(all.len(), 20_001);
    assert_eq!(all[0], 0);
    assert_eq!(all[19_999], 19_999);
    assert_eq!(all[20_000], 20_042);

    // (b) Multi-level dictionary-suffix chain preserves longest-first, order-given output order.
    let chain = ["a", "BA", "ba", "cba", "dcba", "A"];
    for budget in [0usize, 128, usize::MAX] {
        let m = MultiLiteral::with_budget(chain, true, budget);
        let mut last_out = None;
        m.scan(b"dcba", |out| last_out = Some(out));
        let ids: Vec<u32> = m.output(last_out.unwrap()).copied().collect();
        assert_eq!(ids, vec![4, 3, 1, 2, 0, 5], "budget={budget}");
        assert_eq!(m.find(b"DCBA"), Some(4), "budget={budget}");
        assert_eq!(
            m.find_all(b"DCBA"),
            vec![0, 1, 2, 3, 4, 5],
            "budget={budget}"
        );
    }

    // (c) Deterministic DFA vs NFA differential across small/overlapping alphabets & empty patterns.
    let mut rng = Rng(0x5e71_b001_cafe_4242);
    let alphabet = b"abAB0\x00\xff";
    for case in 0..200 {
        let n_pat = 1 + (rng.next_u64() as usize % 24);
        let pats: Vec<Vec<u8>> = (0..n_pat)
            .map(|_| {
                let len = match rng.next_u64() % 10 {
                    0 => 0,
                    1 => 1 + (rng.next_u64() as usize % 18),
                    _ => 1 + (rng.next_u64() as usize % 5),
                };
                (0..len)
                    .map(|_| alphabet[rng.next_u64() as usize % alphabet.len()])
                    .collect()
            })
            .collect();
        let ci = (case & 1) == 0;
        let dfa = MultiLiteral::with_budget(&pats, ci, usize::MAX);
        let nfa_root = MultiLiteral::with_budget(&pats, ci, 0);
        let nfa_mid = MultiLiteral::with_budget(&pats, ci, 512);
        for _ in 0..8 {
            let hlen = rng.next_u64() as usize % 48;
            let hay: Vec<u8> = (0..hlen)
                .map(|_| alphabet[rng.next_u64() as usize % alphabet.len()])
                .collect();
            let want_all = dfa.find_all(&hay);
            let want_first = dfa.find(&hay);
            let want_any = dfa.is_match(&hay);
            for other in [&nfa_root, &nfa_mid] {
                assert_eq!(other.find_all(&hay), want_all, "case={case} ci={ci}");
                assert_eq!(other.find(&hay), want_first, "case={case} ci={ci}");
                assert_eq!(other.is_match(&hay), want_any, "case={case} ci={ci}");
            }
        }
    }
}

/// 6. Cyclic JSON Schema + `unevaluatedProperties`/`unevaluatedItems` must
///    reject undeclared properties/items even when recursion hits the cycle
///    guard, and MMDB `Reader::from_bytes` must reject `node_count` / tree-size
///    overflow headers without truncating or panicking.
#[test]
fn cyclic_json_schema_unevaluated_and_mmdb_overflow_invariants() {
    use wafi_common::json;
    use wafi_common::{json_schema, mmdb};

    // (a) Cyclic schema with `unevaluatedProperties: false`: the root schema
    //     references itself recursively. A payload with an undeclared property
    //     must be rejected (no double-entry cycle bypass).
    let cyclic_obj_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$defs": {
            "node": {
                "type": "object",
                "properties": {
                    "ok": { "type": "integer" },
                    "child": { "$ref": "#/$defs/node" }
                },
                "unevaluatedProperties": false
            }
        },
        "$ref": "#/$defs/node",
        "unevaluatedProperties": false
    });
    let compiled = json_schema::Validator::new(&cyclic_obj_schema).expect("compile cyclic schema");
    let parse = |s: &str| json_schema::Value::parse_bytes_unique(s.as_bytes()).unwrap();
    assert!(compiled.is_valid(&parse(r#"{"ok": 1, "child": {"ok": 2}}"#)));
    assert!(
        !compiled.is_valid(&parse(r#"{"ok": 1, "injected": true}"#)),
        "cyclic schema with unevaluatedProperties: false must reject undeclared root property"
    );
    assert!(
        !compiled.is_valid(&parse(r#"{"ok": 1, "child": {"ok": 2, "injected": true}}"#)),
        "cyclic schema with unevaluatedProperties: false must reject undeclared nested property"
    );

    // Self-recursive root schema with `allOf` + `unevaluatedProperties: false`.
    let self_ref_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "next": { "$ref": "#" }
        },
        "allOf": [{ "$ref": "#" }],
        "unevaluatedProperties": false
    });
    let self_compiled =
        json_schema::Validator::new(&self_ref_schema).expect("compile self-ref schema");
    assert!(self_compiled.is_valid(&parse(r#"{"next": {}}"#)));
    assert!(
        !self_compiled.is_valid(&parse(r#"{"evil": 1}"#)),
        "self-referential allOf + unevaluatedProperties: false must reject extra property"
    );

    // (b) MMDB `Reader::from_bytes` must reject `node_count > u32::MAX` (would
    //     truncate to u32) and tree-size + 16 overflow cleanly.
    const MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
    let mut mmdb_buf = vec![0u8; 64];
    mmdb_buf.extend_from_slice(MARKER);
    // Encode a minimal MMDB metadata map:
    //   map(2): "record_size" => uint16(24), "node_count" => uint64(0x1_0000_0001)
    // MMDB extended/map header: map (type 7) of size 2 => 0xE2
    mmdb_buf.push(0xE2);
    // key 1: utf8_string (type 2) len 11 => (2<<5)|11 = 0x4B
    mmdb_buf.push(0x4B);
    mmdb_buf.extend_from_slice(b"record_size");
    // val 1: uint16 (type 5) size 1 => (5<<5)|1 = 0xA1, 0x18 (24)
    mmdb_buf.extend_from_slice(&[0xA1, 24]);
    // key 2: utf8_string (type 2) len 10 => (2<<5)|10 = 0x4A
    mmdb_buf.push(0x4A);
    mmdb_buf.extend_from_slice(b"node_count");
    // val 2: uint64 (extended type 9 => type 0, size 5 => 0x05, ext type 9-7=2)
    mmdb_buf.extend_from_slice(&[0x05, 0x02, 0x01, 0x00, 0x00, 0x00, 0x01]);
    assert!(
        mmdb::Reader::from_bytes(mmdb_buf).is_err(),
        "MMDB reader must reject node_count > u32::MAX"
    );

    // (c) P2-1: `Graph::valid_check_tracked` must isolate parent/sibling
    //     annotations from child `allOf`, `$ref`, `dependentSchemas`, and
    //     `if`/`then`/`else` subschemas so a child's `unevaluatedProperties: false`
    //     cannot be bypassed by properties evaluated in a parent or sibling.
    let allof_isolation = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "properties": { "a": { "type": "integer" } },
        "allOf": [{
            "properties": { "b": { "type": "integer" } },
            "unevaluatedProperties": false
        }]
    });
    let v_allof = json_schema::Validator::new(&allof_isolation).unwrap();
    assert!(
        !v_allof.is_valid(&parse(r#"{"a": 1, "b": 2}"#)),
        "parent property `a` must not leak into allOf child's unevaluatedProperties: false"
    );

    let ref_isolation = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$defs": {
            "strict": {
                "properties": { "b": { "type": "integer" } },
                "unevaluatedProperties": false
            }
        },
        "properties": { "a": { "type": "integer" } },
        "$ref": "#/$defs/strict"
    });
    let v_ref = json_schema::Validator::new(&ref_isolation).unwrap();
    assert!(
        !v_ref.is_valid(&parse(r#"{"a": 1, "b": 2}"#)),
        "parent property `a` must not leak into $ref target's unevaluatedProperties: false"
    );

    let dep_isolation = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "properties": { "trigger": { "type": "boolean" } },
        "dependentSchemas": {
            "trigger": {
                "properties": { "b": { "type": "integer" } },
                "unevaluatedProperties": false
            }
        }
    });
    let v_dep = json_schema::Validator::new(&dep_isolation).unwrap();
    assert!(
        !v_dep.is_valid(&parse(r#"{"trigger": true, "b": 2}"#)),
        "parent property `trigger` must not leak into dependentSchemas' unevaluatedProperties: false"
    );

    let if_isolation = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "properties": { "a": { "type": "integer" } },
        "if": { "properties": { "a": { "const": 1 } } },
        "then": {
            "properties": { "b": { "type": "integer" } },
            "unevaluatedProperties": false
        }
    });
    let v_if = json_schema::Validator::new(&if_isolation).unwrap();
    assert!(
        !v_if.is_valid(&parse(r#"{"a": 1, "b": 2}"#)),
        "parent/if property `a` must not leak into then branch's unevaluatedProperties: false"
    );

    // (d) P2-2: `multipleOf` on >4096-digit numbers must fail closed rather than
    //     falling back to lossy f64 division (where odd 4100-digit integers round
    //     to even floats and falsely pass `multipleOf: 2`).
    let mult_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "number",
        "multipleOf": 2
    });
    let v_mult = json_schema::Validator::new(&mult_schema).unwrap();
    let odd_huge = format!("{}1", "2".repeat(4100));
    let parsed_huge = json_schema::Value::parse_bytes_unique(odd_huge.as_bytes()).unwrap();
    assert!(
        !v_mult.is_valid(&parsed_huge),
        "4101-digit odd integer must fail closed on multipleOf: 2 (no lossy f64 fallback)"
    );
}

#[cfg(unix)]
#[test]
fn dirfd_refuses_symlinks_and_dotdot_and_kill_process_group_spares_pids_0_and_1() {
    use std::path::PathBuf;
    use wafi_common::{scratch::Scratch, unix_sys};

    let root = Scratch::dir("pass3-dirfd");
    let victim = root.join("victim");
    let real = root.join("real");
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::create_dir_all(&real).unwrap();

    // Symlink at target: trailing `/` and `/.` must still be rejected with O_NOFOLLOW.
    let link = root.join("link");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let link_slash = PathBuf::from(format!("{}/", link.display()));
    let link_dot = link.join(".");
    assert!(
        unix_sys::DirFd::open_or_create_nofollow(&link_slash, 0o700, None).is_err(),
        "DirFd must refuse symlink with trailing slash"
    );
    assert!(
        unix_sys::DirFd::open_or_create_nofollow(&link_dot, 0o700, None).is_err(),
        "DirFd must refuse symlink with trailing /."
    );

    // Intermediate symlink: must be refused whether child exists or not.
    assert!(
        unix_sys::DirFd::open_or_create_nofollow(&link.join("nested"), 0o700, None).is_err(),
        "DirFd must refuse intermediate symlink when creating nested dir"
    );
    assert!(
        !victim.join("nested").exists(),
        "nested dir must not be created inside symlink target"
    );

    // `..` traversal must be rejected even when target exists on disk.
    let dotdot = real.join("..").join("real");
    assert!(
        unix_sys::DirFd::open_or_create_nofollow(&dotdot, 0o700, None).is_err(),
        "DirFd must reject .. components even for existing directories"
    );

    // Valid directory open & create still works cleanly.
    let created = root.join("ok/sub/");
    let dir = unix_sys::DirFd::open_or_create_nofollow(&created, 0o700, None).unwrap();
    let _f = dir.create_new_file("probe.txt", 0o600, None).unwrap();
    assert!(root.join("ok/sub/probe.txt").is_file());

    // P3-2: kill_process_group(0) and kill_process_group(1) must be safe no-ops
    // (never sending kill(-1, SIGKILL) to all processes).
    unix_sys::kill_process_group(0);
    unix_sys::kill_process_group(1);
    unix_sys::kill_process_group(u32::MAX);
}

/// `wafi-common` concurrency, panic-safety, and TLS reclamation invariants:
/// - P11-C1: Dropping a cached `Current` payload that transitively owns two or
///   more nested `Current` cells (the live `Policy -> Feed { headers, set }`
///   shape) during `Cell::refresh()` or `Cell::drop()` must never re-enter
///   `HANDLES.borrow_mut()` (`BorrowMutError` / `SIGABRT`).
/// - P11-C2: `ShardedMap::iter()` and `iter_mut()` hold one shard lock per
///   shard across all entries in that shard, so holding `Ref`/`RefMut` across
///   `next()` (e.g. `max_by_key`, `collect`) never deadlocks under concurrent
///   writers (`retain`/`insert`), and concurrent `swap_remove` never skips an
///   active entry mid-shard.
/// - P11-C3: Dropped `Current` cells recycle slot IDs and reclaim cross-thread
///   TLS-cached payloads on long-lived worker threads once any cell is loaded.
#[test]
fn current_cell_drops_reentrantly_and_sharded_map_iterates_under_contention() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;
    use wafi_common::current::{Current, CurrentOption};
    use wafi_common::sharded::ShardedMap;

    // P11-C1a: Nested double-`Current` drop inside `Cell::refresh` AND
    // `Cell::drop`, plus re-entrant `Current::load` inside a custom `Drop`.
    struct FeedLike {
        headers: Current<Vec<(String, String)>>,
        set: Current<Vec<u32>>,
    }
    struct PolicyLike {
        feed: Option<Arc<FeedLike>>,
    }
    struct ReentrantDrop {
        probe: Arc<Current<u64>>,
        saw: Arc<AtomicUsize>,
    }
    impl Drop for ReentrantDrop {
        fn drop(&mut self) {
            let v = **self.probe.load();
            self.saw.fetch_add(v as usize, Ordering::SeqCst);
        }
    }

    let policy = Current::from_pointee(PolicyLike {
        feed: Some(Arc::new(FeedLike {
            headers: Current::from_pointee(vec![("Authorization".into(), "Bearer s0".into())]),
            set: Current::from_pointee(vec![1, 2, 3]),
        })),
    });
    // Populate this thread's TLS cache for outer + both nested Current cells.
    {
        let p = policy.load();
        let f = p.feed.as_ref().unwrap();
        assert_eq!(f.headers.load().len(), 1);
        assert_eq!(f.set.load().len(), 3);
    }
    // Replace policy so TLS cache is the sole remaining owner of Policy_0 -> Feed.
    policy.store(Arc::new(PolicyLike { feed: None }));
    // Refresh overwrites Policy_0 in TLS and drops Feed (both headers + set).
    assert!(policy.load().feed.is_none());

    // Direct `Cell::drop` on outer `Current` whose TLS slot owns nested `Current`s.
    let probe = Arc::new(Current::from_pointee(7u64));
    let saw = Arc::new(AtomicUsize::new(0));
    {
        let outer = Current::from_pointee((
            FeedLike {
                headers: Current::from_pointee(vec![]),
                set: Current::from_pointee(vec![9]),
            },
            ReentrantDrop {
                probe: Arc::clone(&probe),
                saw: Arc::clone(&saw),
            },
        ));
        let loaded = outer.load();
        assert_eq!(loaded.0.set.load()[0], 9);
        assert_eq!(loaded.0.headers.load().len(), 0);
        drop(loaded);
        drop(outer);
    }
    assert_eq!(
        saw.load(Ordering::SeqCst),
        7,
        "P11-C1: Drop must run cleanly with re-entrant Current::load"
    );

    // P11-C3: Cross-thread reclamation of dropped `Current` payloads on a
    // long-lived worker thread + unloaded cell churn does not leak/pin.
    for _ in 0..2000 {
        let ephemeral = Current::from_pointee(42u64);
        let ephemeral_opt = CurrentOption::from_pointee(99u64);
        drop(ephemeral);
        drop(ephemeral_opt);
    }
    let dropped_count = Arc::new(AtomicUsize::new(0));
    struct DropWatch(Arc<AtomicUsize>);
    impl Drop for DropWatch {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let unrelated = Arc::new(Current::from_pointee(1u64));
    let feed = Arc::new(Current::from_pointee(DropWatch(Arc::clone(&dropped_count))));
    let feed_headers = Arc::new(Current::from_pointee(DropWatch(Arc::clone(&dropped_count))));
    let (loaded_tx, loaded_rx) = mpsc::channel();
    let (sweep_tx, sweep_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let worker = {
        let unrelated = Arc::clone(&unrelated);
        let feed = Arc::clone(&feed);
        let feed_headers = Arc::clone(&feed_headers);
        std::thread::spawn(move || {
            let _ = **unrelated.load();
            let _ = feed.load();
            let _ = feed_headers.load();
            drop(feed);
            drop(feed_headers);
            loaded_tx.send(()).unwrap();
            sweep_rx.recv().unwrap();
            // Worker stays alive and only loads an unrelated Current.
            let _ = **unrelated.load();
            done_tx.send(()).unwrap();
            // Wait until parent checks reclamation before exiting thread.
            sweep_rx.recv().unwrap();
        })
    };
    loaded_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    drop(feed);
    drop(feed_headers);
    // Wake worker to load `unrelated` (must reclaim both retired TLS handles).
    sweep_tx.send(()).unwrap();
    done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        dropped_count.load(Ordering::SeqCst),
        2,
        "P11-C3: long-lived worker thread must reclaim retired Current payloads on next load"
    );
    sweep_tx.send(()).unwrap();
    worker.join().unwrap();

    // P11-C2: `ShardedMap::iter()` + `iter_mut()` under writer contention on a
    // colliding-hash shard must neither deadlock when holding `Ref` across
    // `next()` (`max_by_key` / `collect`) nor skip an always-present active key
    // while a writer performs `retain` (`swap_remove`).
    #[derive(Default)]
    struct SingleShard;
    impl std::hash::Hasher for SingleShard {
        fn finish(&self) -> u64 {
            0x0000_0001_0000_0001
        }
        fn write(&mut self, _: &[u8]) {}
    }
    let map: Arc<ShardedMap<u32, u32, std::hash::BuildHasherDefault<SingleShard>>> =
        Arc::new(ShardedMap::with_hasher(Default::default()));
    // Anchor key `0` is never removed; keys `1..=16` churn via `retain`/`insert`.
    map.insert(0, 10_000);
    for k in 1..=16 {
        map.insert(k, k);
    }

    // Single-threaded `iter_mut().collect()` previously deadlocked immediately.
    {
        let mut refs: Vec<_> = map.iter_mut().collect();
        assert_eq!(refs.len(), 17);
        for r in &mut refs {
            if *r.key() == 0 {
                **r = 20_000;
            }
        }
    }
    assert_eq!(*map.get(&0).unwrap(), 20_000);

    let stop = Arc::new(AtomicBool::new(false));
    let (finish_tx, finish_rx) = mpsc::channel();
    let writer = {
        let map = Arc::clone(&map);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut round = 0u32;
            while !stop.load(Ordering::Relaxed) {
                round = round.wrapping_add(1);
                map.retain(|k, _| *k == 0 || (*k + round) % 2 == 0);
                for k in 1..=16 {
                    map.insert(k, k);
                }
            }
        })
    };
    let reader = {
        let map = Arc::clone(&map);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            for _ in 0..4000 {
                // Exact `State::banned` pattern: `max_by_key` retains `Ref` across `next()`.
                let best = map
                    .iter()
                    .filter(|e| *e.value() > 0)
                    .max_by_key(|e| *e.value())
                    .map(|e| (*e.key(), *e.value()));
                assert_eq!(
                    best,
                    Some((0, 20_000)),
                    "P11-C2: active key 0 must never be skipped by swap_remove mid-shard"
                );
            }
            stop.store(true, Ordering::Relaxed);
            let _ = finish_tx.send(());
        })
    };
    finish_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("P11-C2: ShardedMap::iter().max_by_key() deadlocked under concurrent writer");
    reader.join().unwrap();
    writer.join().unwrap();
}
