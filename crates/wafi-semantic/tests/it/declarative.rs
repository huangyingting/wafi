//! The declarative pilot (`declarative::LDAP`, `declarative::XPATH`) against the
//! hand-written analysers' tests and the #158/#159 invariants
//! (docs/waf/declarative-engine.md §7).

use wafi_semantic::declarative::{LDAP, SpecAnalyser, XPATH};
use wafi_semantic::{AnalysisOutcome, Tier};

fn run(a: &'static SpecAnalyser, input: &[u8]) -> AnalysisOutcome {
    a.inspect(input)
}

fn tier(a: &'static SpecAnalyser, input: &str) -> Option<Tier> {
    run(a, input.as_bytes()).finding.map(|f| f.tier)
}

/// Every LDAP/XPath sample of `tests/it/framework.rs` and `tests/it/robustness.rs`.
#[test]
fn hand_written_analysers_test_rows() {
    for (s, t) in [
        ("*)(uid=*))(|(uid=*", Tier::High),
        ("admin)(&(password=*))", Tier::High),
        ("*)(objectClass=*", Tier::High),
        (")(|(cn=*))", Tier::High),
        ("(|(uid=admin)(uid=root))", Tier::High),
        ("(&(objectClass=user)(cn=John))", Tier::Medium),
    ] {
        assert_eq!(tier(&LDAP, s), Some(t), "LDAP {s:?}");
    }
    for s in [
        "admin)(&)",
        "*)(&",
        "*))%00",
        ")(cn=))\0",
        "admin*)((|userpassword=*)",
        "*()|&'",
    ] {
        assert!(tier(&LDAP, s).is_some(), "LDAP missed: {s:?}");
    }
    for s in ["(foo) (bar)", "func(a=1)", "(2024)", "hello (world)"] {
        assert_eq!(tier(&LDAP, s), None, "LDAP {s:?}");
    }
    for (s, t) in [
        ("' or count(//user)>0 or 'a'='b", Tier::High),
        ("'] | //user/password | a['", Tier::High),
        (
            "admin' and string-length(//password)>5 and '1'='1",
            Tier::High,
        ),
        ("ancestor::*/password", Tier::High),
        ("x'] | //password | //a['", Tier::High),
        ("//div[@class='item']/a[contains(@href,'x')]", Tier::Medium),
    ] {
        assert_eq!(tier(&XPATH, s), Some(t), "XPath {s:?}");
    }
    for s in [
        "https://example.com/a/b",
        "foo | bar",
        "std::vector<int>",
        r#"div[class="pt_product-search-result"][id="wrapper"]:nth-child(3)"#,
        r#"google_tag_manager["rm"]["13306464"](32)"#,
        // `tests/it/budget_and_exemption_invariants.rs` telemetry soup.
        "Qe7;Lm+v|//Kd]((4&1zPq~Rt,9Xc",
        "pR2@w!Lz|/*[Hq]<tWn#Ys5^Ue",
        "Vb8?xT:Gs|/* Q[2`[,-k]!(%y:1/+mv",
        "Zh4&kN=Pq|//Rm<IJ+QC88*7-",
    ] {
        assert_eq!(tier(&XPATH, s), None, "XPath {s:?}");
    }
    for s in [
        "x'] | //password | //a['",
        "x'] | //user/password",
        "x'] | /* or '1'='1",
    ] {
        assert_eq!(tier(&XPATH, s), Some(Tier::High), "XPath {s:?}");
    }
}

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

const LENGTHS: &[usize] = &[
    0, 16, 100, 600, 1100, 1300, 2100, 4200, 8300, 17_500, 33_000, 65_600, 98_400, 131_100,
    140_000, 262_200, 300_000,
];

const SAMPLES: &[(&SpecAnalyser, &str)] = &[
    (&LDAP, "*)(uid=*))(|(uid=*"),
    (&LDAP, "admin)(&)"),
    (&LDAP, "*))%00"),
    (&XPATH, "x'] | //password | //a['"),
    (&XPATH, "' or count(//user)>0 or 'a'='b"),
    (&XPATH, "ancestor::*/password"),
];

/// Padding in front of a detected sample never gives "no finding and
/// complete" (issue #158).
#[test]
fn padding_never_turns_a_finding_into_a_silent_clean() {
    let mut failures = Vec::new();
    for &(a, sample) in SAMPLES {
        let a: &'static SpecAnalyser = a;
        assert!(run(a, sample.as_bytes()).finding.is_some(), "{sample:?}");
        for &unit in PADDINGS {
            // As in `tests/it/budget_and_exemption_invariants.rs`: a padding that
            // changes the sample when glued to it (`aancestor::*` is no axis)
            // is skipped.
            let mut two = unit.repeat(2).into_bytes();
            two.extend_from_slice(sample.as_bytes());
            if run(a, &two).finding.is_none() {
                continue;
            }
            for &len in LENGTHS {
                let mut v = unit.repeat(len.div_ceil(unit.len())).into_bytes();
                v.extend_from_slice(sample.as_bytes());
                let out = run(a, &v);
                if out.finding.is_none() && out.incomplete.is_none() {
                    failures.push(format!("{sample:?} after {len} B of {unit:?}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn paddings_alone_are_clean() {
    for a in [&LDAP, &XPATH] {
        for &unit in PADDINGS {
            let v = unit.repeat(4096 / unit.len());
            assert!(run(a, v.as_bytes()).finding.is_none(), "{unit:?}");
        }
    }
}

/// No wrapper an exemption could look at drops a High finding (issue #159).
#[test]
fn wrappers_never_drop_a_high_finding() {
    let soup = "!@#%^*~[]{}?:".repeat(5);
    let ctl: Vec<u8> = b"\x01abc".repeat(15);
    let ctl_dense: Vec<u8> = b"\x01\x02ab".repeat(160);
    let junk: Vec<u8> = (0..64).map(|i: usize| (i * 131 + 7) as u8 | 0x80).collect();
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    png.extend_from_slice(&junk);
    let wrappers: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"%PDF-1.4\n".to_vec(), b" %%EOF".to_vec()),
        (b"PK\x03\x04".to_vec(), vec![]),
        (png, vec![]),
        (b"\x1f\x8b\x08\0\0\0\0\0\0\x03".to_vec(), junk.clone()),
        (ctl, vec![]),
        (ctl_dense.clone(), ctl_dense),
        (soup.clone().into_bytes(), vec![]),
        (
            format!("{soup} ").into_bytes(),
            format!(" {soup}").into_bytes(),
        ),
        (b"img-src 'self'; ".to_vec(), vec![]),
    ];
    let mut failures = Vec::new();
    for &(a, sample) in SAMPLES {
        let a: &'static SpecAnalyser = a;
        if run(a, sample.as_bytes()).finding.map(|f| f.tier) != Some(Tier::High) {
            continue;
        }
        for (i, (pre, post)) in wrappers.iter().enumerate() {
            // An LDAP value is UTF-8: behind bytes that are not, the item
            // matches nothing, so the NUL truncation bypasses nothing (as a
            // path behind a NUL is no traversal in
            // `tests/it/budget_and_exemption_invariants.rs`).
            if sample == "*))%00" && std::str::from_utf8(pre).is_err() {
                continue;
            }
            let mut v = pre.clone();
            // A wrapper glued to a word would change the word.
            if sample.as_bytes()[0].is_ascii_alphanumeric() {
                v.push(b' ');
            }
            v.extend_from_slice(sample.as_bytes());
            v.extend_from_slice(post);
            if run(a, &v).finding.is_none() {
                failures.push(format!("{sample:?} in wrapper {i}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The units of `tests/it/linearity.rs` that matter for filters and paths, plus
/// each spec's own structural characters, at 64 KiB and 128 KiB.
#[test]
fn pathological_inputs_scale_linearly() {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            for a in [&LDAP, &XPATH] {
                for unit in [
                    ")(",
                    "(&(",
                    "(|(a=*)",
                    "*)(",
                    "(a=b)",
                    "((((",
                    "))))",
                    "|//a",
                    "//a[",
                    "['",
                    "']",
                    "contains(",
                    "count(//a)",
                    "ancestor::*",
                    "/*",
                    "'",
                    "\"",
                    "a|",
                    ")(uid=*",
                    "\\2a",
                    "%00",
                ] {
                    let time = |n: usize| {
                        let v = unit.repeat(n / unit.len()).into_bytes();
                        let t = std::time::Instant::now();
                        for _ in 0..3 {
                            std::hint::black_box(a.inspect(&v));
                        }
                        t.elapsed().as_secs_f64()
                    };
                    time(4096);
                    let x = time(64 * 1024);
                    let y = time(128 * 1024);
                    assert!(y < x * 3.5 + 0.02, "{unit:?}: {x:.4}s -> {y:.4}s");
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
