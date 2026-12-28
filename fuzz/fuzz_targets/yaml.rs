//! YAML documents (wafi-common's `yaml::to_json`, which reads OpenAPI
//! descriptions). No panic; within the limits (nesting 128, a million
//! values with aliases expanded); and what it reads, written as JSON
//! (which is YAML), reads back the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_common::json::Value;
use wafi_fuzz::text;

/// Nesting depth of wafi-common's own JSON value (what `yaml::to_json` returns).
fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 1,
    }
}

/// Number of values in it, containers included.
fn nodes(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(nodes).sum::<usize>(),
        Value::Object(o) => 1 + o.values().map(nodes).sum::<usize>(),
        _ => 1,
    }
}

fuzz_target!(|data: &[u8]| {
    let Some(text) = text(data) else {
        return;
    };
    let Ok(value) = wafi_common::yaml::to_json(text) else {
        return;
    };
    assert!(depth(&value) <= 129, "nested {} deep", depth(&value));
    assert!(nodes(&value) <= 1_000_000);
    let json = wafi_common::json::to_string(&value).unwrap();
    match wafi_common::yaml::to_json(&json) {
        Ok(again) => assert_eq!(again, value, "{json}"),
        Err(e) => panic!("its JSON is refused: {e}: {json}"),
    }
});
