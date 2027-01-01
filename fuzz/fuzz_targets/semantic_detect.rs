//! Multi-language semantic detection engine (`wafi_semantic::Engine` with
//! bounded decoding) on arbitrary bytes. Asserts no panic, no hang, and that:
//! - every direct finding's span lies within the input across all 13 languages,
//! - every prefilter accepts any input for which its analyser produces a finding,
//! - `detect`, `detect_with_profile`, and `inspect_with_profile` agree,
//! - `decode_variants` and `decode_variants_with_profile` produce identical variants,
//!   and each variant's returned profile is its `ByteProfile`,
//! - replaying a variant's path makes the same variant, its span map covers
//!   the input, copied bytes map to equal input bytes, every decoded byte
//!   lies in the variant's recorded changes (#171), and every finding's raw
//!   span lies within the input (#167),
//! - `Engine::detect` and `Engine::inspect` agree on presence and max tier,
//! - every `DetailedFinding.matched_snippet` is bounded to `<= 128` bytes,
//! - `Config::markdown` turns a finding into a Low one at most, never into none
//!   (#177),
//! - `detect_request` is deterministic across repeated calls,
//! - harmless padding of any length never turns a finding into "no finding,
//!   complete" (#158), and a forged file header, control bytes or noise in
//!   front of a High finding never clears it (#159),
//! - a High command substitution stays found behind an apostrophe or `#`, which
//!   hide nothing in a double-quoted string (#192).
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_semantic::context::{Field, Surface};
use wafi_semantic::decode::{
    DecodeConfig, decode_variants, decode_variants_with_profile, span_map,
};
use wafi_semantic::profile::ByteProfile;
use wafi_semantic::{Config, Engine, Language, analyser};

/// A value whose only unescaped backtick is its first byte. No POSIX shell
/// runs it (the substitution is not closed); PowerShell reads the backtick as an escape, so
/// the next word is the command only at the start of the value (#199). What is
/// glued in front joins that word, or takes it as its argument.
fn is_lone_leading_backtick(data: &[u8]) -> bool {
    let escaped = |i: usize| data[1..i].iter().rev().take_while(|&&c| c == b'\\').count() % 2 == 1;
    data.first() == Some(&b'`') && (1..data.len()).all(|i| data[i] != b'`' || escaped(i))
}

/// A UNION read as SQL from the value's first byte. Bytes in front make the
/// value no expression, breaking that injection too; a breakout from a quoted
/// string is read in its quote context, which is checked.
fn is_first_byte_union(language: Language, context: &str, construct: &str) -> bool {
    language == Language::Sql && context == "bare" && construct == "sql.union_select"
}

/// The command substitution of `data` (which has no quotes, escapes or `#`)
/// that holds `span`, innermost: the text `echo "$VALUE"` runs for it.
fn substitution_around<'a>(data: &'a [u8], span: &std::ops::Range<usize>) -> Option<&'a [u8]> {
    let ticks: Vec<usize> = (0..data.len()).filter(|&i| data[i] == b'`').collect();
    let backticks = ticks
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[open, close]| (open, close))
        .filter(|&(open, close)| open < span.start && span.end <= close);
    let dollars = (0..span.start.min(data.len()))
        .filter(|&i| data[i..].starts_with(b"$("))
        .filter_map(|open| {
            let mut depth = 0usize;
            let close = (open + 1..data.len()).find(|&j| {
                match data[j] {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })?;
            (span.end <= close).then_some((open, close))
        });
    backticks
        .chain(dollars)
        .max_by_key(|&(open, _)| open)
        .map(|(open, close)| &data[open..=close])
}

fuzz_target!(|data: &[u8]| {
    let profile = ByteProfile::of(data);
    for &lang in &Language::ALL {
        let a = analyser(lang);
        let direct = a.detect(data);
        let with_prof = a.detect_with_profile(data, &profile);
        let outcome = a.inspect_with_profile(data, &profile);
        assert_eq!(
            direct, with_prof,
            "detect vs detect_with_profile mismatch for {lang:?}"
        );
        assert_eq!(
            direct, outcome.finding,
            "detect vs inspect_with_profile mismatch for {lang:?}"
        );
        if let Some(finding) = direct {
            assert!(finding.span.start <= finding.span.end);
            assert!(finding.span.end <= data.len());
            if !finding.is_over_budget() {
                assert!(
                    a.maybe_matches(&profile),
                    "prefilter rejected positive finding for {lang:?}"
                );
            }
        }
    }

    if data.len() <= 8192 {
        let strict = Engine::new(Config::default().with_decode()).detect(data);
        let prose = Engine::new(Config::default().with_decode().with_markdown()).detect(data);
        assert_eq!(strict.is_some(), prose.is_some(), "markdown lost a finding");
        if let (Some(s), Some(p)) = (strict, prose) {
            assert!(
                p.finding.construct == wafi_semantic::shell::MARKDOWN_CODE_SPAN
                    || p.finding.tier >= wafi_semantic::Tier::Medium
            );
            assert!(
                s.language == p.language || s.language == Language::Shell,
                "markdown concerns shell findings only"
            );
        }
    }

    let dcfg = DecodeConfig::default();
    let d1 = decode_variants(data, &dcfg);
    let d2 = decode_variants_with_profile(data, &profile, &dcfg);
    assert_eq!(d1.variants, d2.variants);
    assert_eq!(d1.over_budget, d2.over_budget);
    // The decoder's profiles are the ones the engine uses (#167).
    assert_eq!(d1.profiles.len(), d1.variants.len());
    for (v, p) in d1.variants.iter().zip(&d1.profiles) {
        assert_eq!(*p, ByteProfile::of(&v.bytes));
    }
    // Each variant maps back to the input: whole to whole, and every byte a
    // step copied unchanged equals the raw byte it came from (#167). Its
    // recorded changes cover every byte a step decoded (#171).
    assert_eq!(d1.changes, d2.changes);
    if data.len() <= 8192 {
        for (v, changes) in d1.variants.iter().zip(&d1.changes) {
            let (bytes, map) = span_map(data, &v.path, &dcfg).expect("a variant's path replays");
            assert_eq!(
                bytes, v.bytes,
                "replaying {:?} made another variant",
                v.path
            );
            assert_eq!(map.steps().len(), v.path.len());
            assert_eq!(map.to_raw(0..v.bytes.len()), 0..data.len());
            for (pos, &b) in v.bytes.iter().enumerate() {
                if let Some(r) = map.copied_from(pos) {
                    assert_eq!(data[r], b, "copied byte {pos} maps to raw {r}");
                } else if let Some(c) = changes {
                    assert!(
                        c.all.iter().any(|r| r.contains(&pos)),
                        "decoded byte {pos} of {:?} outside its changes {:?}",
                        v.path,
                        c.all
                    );
                }
            }
            if let Some(c) = changes {
                for w in c.all.windows(2) {
                    assert!(w[0].end < w[1].start, "changes sorted and disjoint");
                }
                assert!(c.all.last().is_none_or(|r| r.end <= v.bytes.len()));
                assert!(
                    c.last
                        .iter()
                        .all(|l| c.all.iter().any(|r| r.start <= l.start && l.end <= r.end))
                );
            }
        }
    }

    let engine = Engine::new(
        Config::default()
            .with_decode()
            .with_ssrf_oast_domains(["interact.sh", "oastify.com"]),
    );
    let best = engine.detect(data);
    let report = engine.inspect(data);
    let max_all = report.findings.iter().map(|d| d.finding.tier).max();
    let best_tier = best.as_ref().map(|d| d.finding.tier);
    assert_eq!(
        best_tier, max_all,
        "Engine::detect vs Engine::inspect max tier mismatch"
    );
    for d in &report.findings {
        assert!(d.matched_snippet.len() <= 128);
        // Every finding's span maps back into the input (#167).
        let raw = d.raw_span.clone().expect("raw span of an engine finding");
        assert!(raw.start <= raw.end && raw.end <= data.len());
        if d.decode_path.is_empty() {
            assert_eq!(raw, d.finding.span);
        }
    }

    // Completeness & fake-magic invariant (#158, #159):
    // Prepending a fake `%PDF-1.4\n` header when `data` produced a raw finding
    // and begins with an explicit syntactic boundary (`'`, `"`, `;`, `<`, `{`, `|`)
    // must never silently clear a finding.
    // Not exemption cases, where the finding rests on how the value starts:
    // - read as a JSON document (`json_value`): any prefix makes it not JSON;
    // - a UNION read from the first byte (`is_first_byte_union`);
    // - a shell redirection at the start beside an unbalanced quote: a syntax
    //   error behind a line as at the start (a runnable one stays found).
    if let Some(ref b) = best
        && b.decode_path.is_empty()
        && b.finding.context != "json_value"
        && !is_first_byte_union(b.language, b.finding.context, b.finding.construct)
        && !(b.language == Language::Shell
            && data[0] == b'<'
            && b.finding.span.start == 0
            && b"'\""
                .iter()
                .any(|&q| data.iter().filter(|&&c| c == q).count() % 2 == 1))
        && data.len() <= 2048
        && matches!(data.first(), Some(b'\'' | b'"' | b';' | b'<' | b'{' | b'|'))
    {
        let mut padded = Vec::with_capacity(9 + data.len());
        padded.extend_from_slice(b"%PDF-1.4\n");
        padded.extend_from_slice(data);
        let pad_rep = engine.inspect(&padded);
        assert!(
            pad_rep.best.is_some() || !pad_rep.is_complete(),
            "fake %PDF-1.4\\n prefix silently cleared {:?} finding",
            b.finding.construct
        );
    }

    // Padding invariant (#158): a sample still detected after two units of a
    // harmless padding is never "no finding, complete" after any longer run.
    if let Some(ref b) = best
        && !b.finding.is_over_budget()
        && data.len() <= 4096
    {
        const PADS: &[&[u8]] = &[
            b" ",
            b"a ",
            b"1;",
            b"1+",
            b"\"aaa\",",
            b"http://a.com/ ",
            b"%41",
        ];
        const LENGTHS: &[usize] = &[600, 1100, 2100, 4200, 17_500];
        let sel = data
            .iter()
            .fold(0usize, |h, &c| h.wrapping_mul(31).wrapping_add(c as usize));
        let unit = PADS[sel % PADS.len()];
        // Past the 128 KiB scan windows only now and then: it is slow.
        let len = if sel % 16 == 0 {
            140_000
        } else {
            LENGTHS[(sel / PADS.len()) % LENGTHS.len()]
        };
        let pad = |n: usize| {
            let mut v = unit.repeat(n.div_ceil(unit.len()));
            v.extend_from_slice(data);
            v
        };
        if engine.detect(&pad(2 * unit.len())).is_some() {
            let rep = engine.inspect(&pad(len));
            assert!(
                rep.best.is_some() || !rep.is_complete(),
                "{len} B of {:?} padding silently cleared {:?}",
                String::from_utf8_lossy(unit),
                b.finding.construct
            );
        }
    }

    // Exemption invariant (#159): a forged file header, control bytes or
    // telemetry noise in front of a High finding never clears it. A shell
    // command at the start of a value that starts with a redirection is no
    // case: what is glued in front is that simple command's first word, and
    // the command becomes its argument (`x <a php a>a` runs `x`).
    if let Some(ref b) = best
        && b.finding.tier == wafi_semantic::Tier::High
        && b.decode_path.is_empty()
        && b.finding.context != "json_value"
        && data.len() <= 2048
        && matches!(data.first(), Some(b'\'' | b'"' | b';' | b'<' | b'|' | b'`'))
        && !(b.language == Language::Shell && data[0] == b'<' && b.finding.span.start == 0)
        && !(b.language == Language::Shell && is_lone_leading_backtick(data))
        && !is_first_byte_union(b.language, b.finding.context, b.finding.construct)
    {
        const PREFIXES: &[&[u8]] = &[
            b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\x01\0\0\0\x01\0\x08\x06\0\0\0\x1f\x15\xc4\x89",
            b"\x1f\x8b\x08\0\0\0\0\0\0\x03\xed\x9d\x0b\x70\x14\xd5\x99\xc7\x7f\x92\x1b\x8c\xde\xf1\x03",
            b"\x01abc\x01abc\x01abc\x01abc\x01abc\x01abc\x01abc\x01abc\x01abc\x01abc\x01abc\x01abc",
            b"!@#%^*~[]{}?:!@#%^*~[]{}?:!@#%^*~[]{}?:!@#%^*~[]{}?:!@#%^*~[]{}?: ",
        ];
        for prefix in PREFIXES {
            // A NUL ends a file name: a path behind a NUL-bearing header is no
            // longer a traversal, which is no exemption.
            if b.language == wafi_semantic::Language::Path && prefix.contains(&0) {
                continue;
            }
            let mut wrapped = prefix.to_vec();
            wrapped.extend_from_slice(data);
            let rep = engine.inspect(&wrapped);
            assert!(
                rep.best.is_some() || !rep.is_complete(),
                "prefix {:?} silently cleared {:?}",
                String::from_utf8_lossy(prefix),
                b.finding.construct
            );
        }
    }

    // Apostrophe invariant (#192): `echo "$VALUE"` runs a substitution whatever
    // apostrophe or `#` is in front of it. Values without quotes, escapes and
    // `#` of their own, so that the substitutions pair the same way. Inside
    // double quotes only a substitution's own text decides whether it runs, so
    // the claim is for one found when read alone: a finding that rests on the
    // unquoted reading around it (`` x(y);`;{id` ``, where `;{id` is a syntax
    // error in every shell) says nothing about `echo "$VALUE"`.
    if let Some(ref b) = best
        && b.finding.tier == wafi_semantic::Tier::High
        && b.finding.construct == "shell.command_substitution"
        && b.decode_path.is_empty()
        && data.len() <= 2048
        && !data
            .iter()
            .any(|&c| matches!(c, b'\'' | b'"' | b'\\' | b'#'))
        && let Some(substitution) = substitution_around(data, &b.finding.span)
        && engine.detect(substitution).is_some_and(|s| {
            s.finding.tier == wafi_semantic::Tier::High
                && s.finding.construct == "shell.command_substitution"
        })
    {
        for prefix in [&b"it's good "[..], b"# "] {
            let value = [prefix, data].concat();
            let rep = engine.inspect(&value);
            assert!(
                rep.best.is_some() || !rep.is_complete(),
                "{:?} in front hid a {:?} finding",
                String::from_utf8_lossy(prefix),
                b.finding.construct
            );
        }
    }

    // Whole-request determinism (#165).
    if data.len() >= 4 {
        let mid = data.len() / 2;
        let fields = [
            Field::new(Surface::QueryValue, Some("a"), &data[..mid]),
            Field::new(Surface::FormField, Some("a"), &data[mid..]),
        ];
        let v1 = engine.detect_request(&fields);
        let v2 = engine.detect_request(&fields);
        assert_eq!(v1, v2);
    }
});
