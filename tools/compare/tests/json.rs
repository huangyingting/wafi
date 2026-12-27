//! wafi-core's JSON reader (`json_schema::Value::parse`, which reads
//! request bodies for schema validation) against `serde_json` 1.0.157:
//! generated documents (numbers of every shape, escapes, surrogate pairs,
//! whitespace, nesting at the limit), and the same with random edits,
//! where both must read the same value or both refuse.
//!
//! Deliberate differences (README.md): ours keeps numbers exactly as
//! written; `serde_json` reads them into `f64` (or `i64`/`u64`), so
//! numbers are compared as `serde_json` holds them (ours rounded the same
//! way), and numbers beyond `f64`'s range (`1e400`), which `serde_json`
//! refuses, ours reads.

use serde_json::Value as Serde;
use wafi_compare::diff::json::{agrees, compare as compare_text, out_of_range};
use wafi_compare::{self as compare, Rng, each};
use wafi_core::json_schema::Value;

/// A JSON number literal: valid ones of every shape, and some that are
/// not (leading zeros, a bare dot, a lone sign, hex).
fn number(rng: &mut Rng) -> String {
    let digits = |rng: &mut Rng, n: usize| -> String {
        (0..n).map(|_| char::from(b'0' + rng.u8(0..10))).collect()
    };
    let mut s = String::new();
    if rng.bool() {
        s.push('-');
    }
    match rng.u8(..10) {
        0 => s.push('0'),
        1 => s.push_str(&format!("0{}", {
            let n = rng.usize(1..3);
            digits(rng, n)
        })), // invalid
        2 => {
            // Long: past 18 digits, past u64 and i64.
            s.push(char::from(b'1' + rng.u8(0..9)));
            s.push_str(&{
                let n = rng.usize(15..40);
                digits(rng, n)
            });
        }
        _ => {
            s.push(char::from(b'1' + rng.u8(0..9)));
            s.push_str(&{
                let n = rng.usize(0..20);
                digits(rng, n)
            });
        }
    }
    if s.ends_with('-') {
        s.push('7');
    }
    if rng.u8(..3) == 0 {
        s.push('.');
        s.push_str(&{
            let n = rng.usize(0..25);
            digits(rng, n)
        }); // none: invalid
    }
    if rng.u8(..3) == 0 {
        s.push(['e', 'E'][rng.usize(..2)]);
        if rng.bool() {
            s.push(['+', '-'][rng.usize(..2)]);
        }
        s.push_str(&rng.u32(0..400).to_string()[..]);
    }
    if rng.u8(..30) == 0 {
        s = [
            "-", ".5", "1.", "+1", "0x1F", "Infinity", "NaN", "1e", "1e+", "--1", "-0", "0e0",
            "1E400", "-1e-400",
        ][rng.usize(..14)]
        .to_string();
    }
    s
}

/// A JSON string literal: plain text, escapes of each kind, `\u`
/// escapes of every code unit (surrogate pairs, lone halves), raw control
/// characters (invalid), stray backslashes.
fn string(rng: &mut Rng) -> String {
    let mut s = String::from("\"");
    for _ in 0..rng.usize(0..10) {
        match rng.u8(..10) {
            0 => s.push_str(
                ["\\n", "\\\"", "\\\\", "\\/", "\\b", "\\f", "\\r", "\\t"][rng.usize(..8)],
            ),
            1 => s.push_str(&format!("\\u{:04x}", rng.u16(..))),
            2 => s.push_str(&format!(
                "\\u{:04X}\\u{:04x}",
                rng.u16(0xd800..0xdc00),
                rng.u16(0xdc00..0xe000)
            )),
            3 if rng.u8(..4) == 0 => s.push(char::from(rng.u8(0..0x20))),
            4 if rng.u8(..4) == 0 => {
                s.push_str(["\\", "\\x41", "\\u12", "\\U0041", "\\'"][rng.usize(..5)])
            }
            _ => {
                let n = rng.usize(0..5);
                let t = compare::text(rng, n);
                s.push_str(
                    &t.replace(['"', '\\'], "")
                        .replace(|c: char| (c as u32) < 0x20, ""),
                );
            }
        }
    }
    s.push('"');
    s
}

fn space(rng: &mut Rng) -> &'static str {
    match rng.u8(..6) {
        0 => " ",
        1 => "\n\t ",
        2 if rng.u8(..10) == 0 => "\u{a0}", // not JSON whitespace
        2 if rng.u8(..10) == 0 => "\x0c",   // not JSON whitespace either
        _ => "",
    }
}

/// A document `depth` levels deep at most.
fn document(rng: &mut Rng, depth: usize, out: &mut String) {
    out.push_str(space(rng));
    match rng.u8(..if depth == 0 { 6 } else { 9 }) {
        0 => {
            let words = if rng.u8(..20) == 0 { 5 } else { 3 };
            out.push_str(["null", "true", "false", "nul", "True"][rng.usize(..words)])
        }
        1 | 2 => out.push_str(&number(rng)),
        3..=5 => out.push_str(&string(rng)),
        6 | 7 => {
            out.push('[');
            let n = rng.usize(0..5);
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                document(rng, depth - 1, out);
            }
            if n > 0 && rng.u8(..40) == 0 {
                out.push(','); // trailing comma: invalid
            }
            out.push(']');
        }
        _ => {
            out.push('{');
            let n = rng.usize(0..5);
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(space(rng));
                // Keys repeat now and then (the last one counts).
                let key = match rng.u8(..4) {
                    0 => "\"k\"".to_string(),
                    _ => string(rng),
                };
                out.push_str(&key);
                out.push_str(space(rng));
                out.push(':');
                document(rng, depth - 1, out);
            }
            out.push('}');
        }
    }
    out.push_str(space(rng));
}

#[test]
fn generated_documents_agree() {
    each(
        "json documents",
        150_000,
        |rng, _| {
            let mut out = String::new();
            document(rng, 4, &mut out);
            out.into_bytes()
        },
        |text| compare_text(text),
    );
}

#[test]
fn edited_documents_agree() {
    each(
        "json edits",
        150_000,
        |rng, _| {
            let v = {
                let mut out = String::new();
                document(rng, 4, &mut out);
                out
            };
            compare::mutate(
                rng,
                v.as_bytes(),
                b"{}[],:\"\\0123456789.eE+-tfn \n\xff\xc3",
            )
        },
        |text| compare_text(text),
    );
}

/// Nesting up to the limit both have (127 levels) and past it, in arrays
/// and objects.
#[test]
fn nesting_limit_agrees() {
    for depth in [1, 100, 126, 127, 128, 129, 130, 1000, 100_000] {
        for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
            let text = format!("{}1{}", open.repeat(depth), close.repeat(depth));
            let ours = Value::parse(&text).is_ok();
            let theirs = serde_json::from_str::<Serde>(&text).is_ok();
            assert_eq!(ours, theirs, "{open} x {depth}");
        }
    }
}

/// Numbers ours reads round-trip through their text, exactly.
#[test]
fn numbers_round_trip() {
    each(
        "json numbers",
        200_000,
        |rng, _| number(rng),
        |text| {
            let Some(n) = wafi_core::json_schema::Number::parse(text) else {
                return match serde_json::from_str::<Serde>(text) {
                    Ok(Serde::Number(_)) => Err("serde_json reads it".into()),
                    _ => Ok(()),
                };
            };
            let again = wafi_core::json_schema::Number::parse(&n.to_string());
            if again.as_ref() != Some(&n) {
                return Err(format!("{n} read back as {again:?}"));
            }
            match serde_json::from_str::<Serde>(text) {
                Ok(Serde::Number(s)) => agrees(&Value::Number(n), &Serde::Number(s)),
                Ok(other) => Err(format!("serde_json read {other}")),
                Err(_) if out_of_range(text) => Ok(()),
                Err(e) => Err(format!("serde_json refuses it: {e}")),
            }
        },
    );
}

// --- wafi_common::json (the LLM API's values) -------------------------------

#[test]
fn values_read_and_write_alike() {
    each(
        "json values",
        150_000,
        |rng, _| {
            let mut out = String::new();
            document(rng, 4, &mut out);
            out.into_bytes()
        },
        |text| wafi_compare::diff::json_value::compare(text),
    );
}

#[test]
fn edited_values_read_alike() {
    each(
        "json value edits",
        150_000,
        |rng, _| {
            let mut out = String::new();
            document(rng, 4, &mut out);
            compare::mutate(
                rng,
                out.as_bytes(),
                b"{}[],:\"\\0123456789.eE+-tfn \n\xff\xc3",
            )
        },
        |text| wafi_compare::diff::json_value::compare(text),
    );
}

#[test]
fn value_nesting_limit_agrees() {
    for depth in [1, 100, 126, 127, 128, 129, 1000, 100_000] {
        for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
            let text = format!("{}1{}", open.repeat(depth), close.repeat(depth));
            wafi_compare::diff::json_value::compare(text.as_bytes())
                .unwrap_or_else(|e| panic!("{open} x {depth}: {e}"));
        }
    }
}

/// Floats of every exponent (random bits, and round numbers near the
/// layout's thresholds) written alike, as `f64` and `f32`.
#[test]
fn floats_are_written_alike() {
    each(
        "json floats",
        300_000,
        |rng, i| match i % 6 {
            0 => rng.u64(..),
            1 => u64::from(rng.u32(..)),
            // Binade boundaries (the interval below is half as wide), as
            // f64 and as f32.
            2 => u64::from(rng.u32(..0x800)) << 52,
            3 => u64::from(rng.u32(..0x100)) << 23,
            // Subnormals, and their neighbours.
            4 => rng.u64(..1 << 54) >> rng.u32(..54),
            _ => {
                let e = rng.u32(..60) as i32 - 30;
                let digits = rng.u64(1..1_000_000);
                (digits as f64 * 10f64.powi(e)).to_bits()
            }
        },
        |bits| wafi_compare::diff::json_value::compare_float(*bits),
    );
}

/// f32s across every exponent: a stride through all bit patterns.
#[test]
fn f32_stride_is_written_alike() {
    let mut bits: u32 = 0;
    while let Some(next) = bits.checked_add(997) {
        wafi_compare::diff::json_value::compare_float(u64::from(bits))
            .unwrap_or_else(|e| panic!("{bits:#x}: {e}"));
        bits = next;
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
enum Part {
    Text(String),
    Image { url: String, detail: Option<String> },
    Pair(i64, f64),
    Stop,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct Message {
    role: String,
    parts: Vec<Part>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    weights: std::collections::BTreeMap<u16, f32>,
    flags: (bool, char),
}

/// Typed values (structs, every kind of enum variant, maps with number
/// keys, tuples) written and read alike.
#[test]
fn typed_values_are_alike() {
    each(
        "json typed",
        50_000,
        |rng, _| {
            let n = rng.usize(..4);
            let t = compare::text(rng, n);
            Message {
                role: t.clone(),
                parts: (0..rng.usize(..4))
                    .map(|_| match rng.u8(..4) {
                        0 => Part::Text(t.clone()),
                        1 => Part::Image {
                            url: t.clone(),
                            detail: rng.bool().then(|| t.clone()),
                        },
                        2 => Part::Pair(rng.u64(..) as i64, f64::from_bits(rng.u64(..))),
                        _ => Part::Stop,
                    })
                    .collect(),
                name: rng.bool().then(|| t.clone()),
                weights: (0..rng.usize(..3))
                    .map(|_| (rng.u16(..), f32::from_bits(rng.u32(..))))
                    .collect(),
                flags: (rng.bool(), t.chars().next().unwrap_or('\u{1}')),
            }
        },
        |m| {
            let o = wafi_common::json::to_string(m).unwrap();
            let t = serde_json::to_string(m).unwrap();
            compare::same("written", &o, &t)?;
            let back_o = wafi_common::json::from_str::<Message>(&o).map(|m| format!("{m:?}"));
            let back_t = serde_json::from_str::<Message>(&t).map(|m| format!("{m:?}"));
            compare::same("read", back_o.ok(), back_t.ok())?;
            // Edited, so some fail: both refuse the same.
            let mut edited = o.clone().into_bytes();
            if !edited.is_empty() {
                let at = (edited.len() * 7 / 13) % edited.len();
                edited.remove(at);
            }
            let o2 = wafi_common::json::from_slice::<Message>(&edited).map(|m| format!("{m:?}"));
            let t2 = serde_json::from_slice::<Message>(&edited).map(|m| format!("{m:?}"));
            compare::same(&format!("read edited {:?}", String::from_utf8_lossy(&edited)), o2.ok(), t2.ok())?;
            let v = wafi_common::json::to_value(m).unwrap();
            compare::same("to_value", wafi_common::json::to_string(&v).unwrap(), {
                let v = serde_json::to_value(m).unwrap();
                serde_json::to_string(&v).unwrap()
            })
        },
    );
}

/// Typed reads refuse what serde_json refuses: repeated fields, a missing
/// field, the wrong type, trailing text.
#[test]
fn typed_reads_refuse_alike() {
    #[derive(Debug, PartialEq, serde::Deserialize)]
    struct Small {
        a: u8,
        b: Option<String>,
    }
    for text in [
        r#"{"a": 1}"#,
        r#"{"a": 1, "a": 2}"#,
        r#"{"b": "x"}"#,
        r#"{"a": 256}"#,
        r#"{"a": -1}"#,
        r#"{"a": 1.5}"#,
        r#"{"a": "1"}"#,
        r#"{"a": 1, "b": null}"#,
        r#"{"a": 1, "b": "\u00e9"}"#,
        r#"{"a": 1, "c": [1, {"d": []}]}"#,
        r#"{"a": 1} x"#,
        r#"{"a": 1,}"#,
        r#"[1, null]"#,
        r#"[1]"#,
        r#"[1, null, 3]"#,
    ] {
        let o = wafi_common::json::from_str::<Small>(text).map(|v| format!("{v:?}")).ok();
        let t = serde_json::from_str::<Small>(text).map(|v| format!("{v:?}")).ok();
        assert_eq!(o, t, "{text}");
    }
}
