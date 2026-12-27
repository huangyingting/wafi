//! `wafi_common::json` (the LLM API's JSON values) against `serde_json`
//! 1.0.157: documents read by both (the same value, or both refusing),
//! values written by both (the same text, compact and indented), the
//! comparison tests/json.rs and the differential fuzz target make.
//!
//! Floats are read correctly rounded by both here: this workspace builds
//! `serde_json` with `float_roundtrip` (another crate turns it on). The
//! gateway built it without, which could be one unit in the last place
//! off on long numbers; ours never is (README.md).

use serde_json::Value as Serde;
use wafi_common::json::{self as ours, Value};

/// Whether ours holds what serde_json holds: the same kinds, the same
/// numbers (floats to the bit).
pub fn agrees(o: &Value, t: &Serde) -> Result<(), String> {
    match (o, t) {
        (Value::Null, Serde::Null) => Ok(()),
        (Value::Bool(a), Serde::Bool(b)) if a == b => Ok(()),
        (Value::String(a), Serde::String(b)) if a == b => Ok(()),
        (Value::Number(a), Serde::Number(b)) => {
            let same = if b.is_u64() {
                a.is_u64() && a.as_u64() == b.as_u64()
            } else if b.is_i64() {
                a.is_i64() && !a.is_u64() && a.as_i64() == b.as_i64()
            } else {
                let (x, y) = (a.as_f64().unwrap(), b.as_f64().unwrap());
                a.is_f64() && x.to_bits() == y.to_bits()
            };
            if same {
                Ok(())
            } else {
                Err(format!("number: ours {a:?}, theirs {b:?}"))
            }
        }
        (Value::Array(a), Serde::Array(b)) if a.len() == b.len() => {
            a.iter().zip(b).try_for_each(|(a, b)| agrees(a, b))
        }
        (Value::Object(a), Serde::Object(b)) if a.len() == b.len() => {
            for ((ka, va), (kb, vb)) in a.iter().zip(b) {
                if ka != kb {
                    return Err(format!("keys: ours {ka:?}, theirs {kb:?}"));
                }
                agrees(va, vb)?;
            }
            Ok(())
        }
        _ => Err(format!("ours {o}, theirs {t}")),
    }
}

/// serde_json's value as ours, exactly.
pub fn from_serde(t: &Serde) -> Value {
    match t {
        Serde::Null => Value::Null,
        Serde::Bool(b) => Value::Bool(*b),
        Serde::Number(n) => {
            if let Some(u) = n.as_u64() {
                Value::from(u)
            } else if let Some(i) = n.as_i64() {
                Value::from(i)
            } else {
                Value::from(n.as_f64().unwrap())
            }
        }
        Serde::String(s) => Value::String(s.clone()),
        Serde::Array(a) => Value::Array(a.iter().map(from_serde).collect()),
        Serde::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), from_serde(v))).collect()),
    }
}

/// The same value written by both: the same text, compact and indented.
pub fn writes_alike(t: &Serde) -> Result<(), String> {
    let o = from_serde(t);
    crate::same(
        "written",
        ours::to_string(&o).unwrap(),
        serde_json::to_string(t).unwrap(),
    )?;
    crate::same(
        "written directly",
        String::from_utf8(o.to_vec()).unwrap(),
        serde_json::to_string(t).unwrap(),
    )?;
    crate::same("displayed", o.to_string(), t.to_string())?;
    crate::same(
        "written, indented",
        ours::to_string_pretty(&o).unwrap(),
        serde_json::to_string_pretty(t).unwrap(),
    )
}

/// One document: the same value (and the same text written), or both
/// refusing.
pub fn compare(text: &[u8]) -> Result<(), String> {
    let o = ours::from_slice::<Value>(text);
    let t = serde_json::from_slice::<Serde>(text);
    match (&o, &t) {
        (Ok(a), Ok(b)) => {
            agrees(a, b)?;
            writes_alike(b)
        }
        (Err(_), Err(_)) => Ok(()),
        _ => Err(format!(
            "ours {:?}, theirs {:?}",
            o.as_ref().err(),
            t.as_ref().err()
        )),
    }
}

/// A float written by both, as `f64` and as `f32`.
pub fn compare_float(bits: u64) -> Result<(), String> {
    let f = f64::from_bits(bits);
    crate::same(
        "f64",
        ours::to_string(&f).unwrap(),
        serde_json::to_string(&f).unwrap(),
    )?;
    let g = f32::from_bits(bits as u32);
    crate::same(
        "f32",
        ours::to_string(&g).unwrap(),
        serde_json::to_string(&g).unwrap(),
    )
}
