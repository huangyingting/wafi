use super::{Map, Number, Value, from_slice, from_str, from_value, to_string, to_value};

fn read(text: &str) -> Value {
    from_str(text).unwrap_or_else(|e| panic!("{text}: {e}"))
}

#[test]
fn reads_and_writes_documents() {
    for (text, written) in [
        ("null", "null"),
        (" true ", "true"),
        ("[1, -2, 3.5, \"x\"]", "[1,-2,3.5,\"x\"]"),
        (
            "{\"b\": 1, \"a\": [], \"c\": {}}",
            "{\"a\":[],\"b\":1,\"c\":{}}",
        ),
        ("{\"a\": 1, \"a\": 2}", "{\"a\":2}"),
        ("\"\\u00e9\\ud83d\\ude00\\n\\/\"", "\"é😀\\n/\""),
        ("\"\\u001f\\u007f\"", "\"\\u001f\u{7f}\""),
        ("18446744073709551615", "18446744073709551615"),
        ("-9223372036854775808", "-9223372036854775808"),
        ("-9223372036854775809", "-9.223372036854776e+18"),
        ("18446744073709551616", "1.8446744073709552e+19"),
        ("-0", "-0.0"),
        ("0.0", "0.0"),
        ("1e2", "100.0"),
        ("1E-7", "1e-7"),
        ("123456789012345678e5", "1.2345678901234568e+22"),
        ("0.0001234", "0.0001234"),
        ("0.00001234", "0.00001234"),
        ("0.000001234", "1.234e-6"),
        ("1e16", "1e+16"),
        ("1e15", "1000000000000000.0"),
        ("1234567890123456.0", "1234567890123456.0"),
        ("1e400e", ""),
    ] {
        if written.is_empty() {
            assert!(from_str::<Value>(text).is_err(), "{text}");
            continue;
        }
        assert_eq!(to_string(&read(text)).unwrap(), written, "{text}");
    }
}

#[test]
fn refuses_what_is_not_json() {
    for text in [
        "",
        " ",
        "nul",
        "[1,]",
        "{\"a\":1,}",
        "[1 2]",
        "{1:2}",
        "01",
        "-",
        "1.",
        "1e",
        "1e+",
        ".5",
        "+1",
        "\"\\x\"",
        "\"\\ud800\"",
        "\"\\ud800\\u0041\"",
        "\"\\udc00\"",
        "\"a\u{1}\"",
        "\"open",
        "[",
        "{\"a\"",
        "1e400",
        "-1e400",
        "true false",
        "[] x",
        "\"\\u12\"",
        "\"\\u12g4\"",
    ] {
        assert!(from_str::<Value>(text).is_err(), "{text:?}");
    }
    assert!(from_slice::<Value>(b"\"\xff\"").is_err());
    assert!(from_slice::<Value>(b"[\"\xc3\xa9\"]").is_ok());
}

#[test]
fn nesting_is_limited() {
    let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    assert!(from_str::<Value>(&deep(127)).is_ok());
    assert!(from_str::<Value>(&deep(128)).is_err());
    let objects = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
    assert!(from_str::<Value>(&objects(127)).is_ok());
    assert!(from_str::<Value>(&objects(128)).is_err());
    // Deeper than any stack: refused, not a crash.
    assert!(from_str::<Value>(&deep(1_000_000)).is_err());
}

#[test]
fn numbers_keep_their_kind() {
    assert!(read("1").is_u64());
    assert!(read("-1").is_i64() && !read("-1").is_u64());
    assert!(read("1.0").is_f64());
    assert_eq!(read("-0").as_f64(), Some(-0.0));
    assert_eq!(read("9223372036854775807").as_i64(), Some(i64::MAX));
    assert_eq!(read("9223372036854775808").as_i64(), None);
    // Correctly rounded.
    assert_eq!(
        read("2.2250738585072011e-308").as_f64(),
        Some(2.225073858507201e-308)
    );
    assert_eq!(Number::from_f64(f64::NAN), None);
    assert_eq!(Value::from(f64::INFINITY), Value::Null);
}

#[test]
fn the_macro_builds_values() {
    let name = "w";
    let n = 3;
    let v = json!({
        "a": null,
        "b": [1, "two", [], {}, null, {"c": n}],
        (name): -1.5,
        "d": name,
        "e": Some(true),
        "f": None::<u8>,
    });
    assert_eq!(
        to_string(&v).unwrap(),
        r#"{"a":null,"b":[1,"two",[],{},null,{"c":3}],"d":"w","e":true,"f":null,"w":-1.5}"#
    );
    assert_eq!(json!([]), Value::Array(vec![]));
    assert_eq!(json!(null), Value::Null);
    assert_eq!(json!("x"), "x");
    assert_eq!(json!(7), 7);
}

#[test]
fn values_index_and_compare() {
    let mut v = read(r#"{"a": [10, {"b": "x"}], "c~d": 1, "e/f": 2}"#);
    assert_eq!(v["a"][0], 10);
    assert_eq!(v["a"][1]["b"], "x");
    assert_eq!(v["missing"]["more"], Value::Null);
    assert_eq!(v.pointer("/a/1/b"), Some(&json!("x")));
    assert_eq!(v.pointer("/c~0d"), Some(&json!(1)));
    assert_eq!(v.pointer("/e~1f"), Some(&json!(2)));
    assert_eq!(v.pointer("/a/01"), None);
    assert_eq!(v.pointer(""), Some(&v.clone()));
    v["new"]["deep"] = json!(true);
    assert_eq!(v["new"]["deep"], true);
    *v.pointer_mut("/a/0").unwrap() = json!(11);
    assert_eq!(v["a"][0], 11u8);
    assert_eq!(v.get("a").and_then(|a| a.get(5)), None);
    assert_eq!(v["a"].take(), json!([11, {"b": "x"}]));
    assert!(v["a"].is_null());
    assert_eq!(format!("{}", json!({"k": [1.5]})), r#"{"k":[1.5]}"#);
    assert_eq!(
        format!("{:#}", json!({"k": [1, {}], "e": []})),
        "{\n  \"e\": [],\n  \"k\": [\n    1,\n    {}\n  ]\n}"
    );
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
enum Shape {
    Dot,
    Circle(f64),
    Pair(u8, u8),
    Box { w: u32, h: u32 },
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct Doc {
    name: String,
    #[serde(default)]
    tags: Vec<String>,
    shapes: Vec<Shape>,
    extra: Option<Value>,
    map: std::collections::BTreeMap<u32, bool>,
}

#[test]
fn typed_values_round_trip() {
    let doc = Doc {
        name: "n\"1".into(),
        tags: vec!["a".into()],
        shapes: vec![
            Shape::Dot,
            Shape::Circle(0.5),
            Shape::Pair(1, 2),
            Shape::Box { w: 3, h: 4 },
        ],
        extra: Some(json!({"x": [1]})),
        map: [(1, true), (20, false)].into(),
    };
    let text = to_string(&doc).unwrap();
    assert_eq!(
        text,
        r#"{"name":"n\"1","tags":["a"],"shapes":["Dot",{"Circle":0.5},{"Pair":[1,2]},{"Box":{"w":3,"h":4}}],"extra":{"x":[1]},"map":{"1":true,"20":false}}"#
    );
    assert_eq!(from_str::<Doc>(&text).unwrap(), doc);
    let value = to_value(&doc).unwrap();
    assert_eq!(to_string(&value).unwrap().len(), text.len());
    assert_eq!(from_value::<Doc>(value).unwrap(), doc);
    assert!(from_str::<Doc>(r#"{"name": 1}"#).is_err());
    assert_eq!(
        from_str::<Shape>(r#"{"Box": {"w": 1, "h": 2}}"#).unwrap(),
        Shape::Box { w: 1, h: 2 }
    );
}

#[test]
fn maps_keep_keys_in_order() {
    let mut m = Map::new();
    m.insert("b".into(), json!(1));
    m.insert("a".into(), json!(2));
    assert_eq!(m.keys().collect::<Vec<_>>(), ["a", "b"]);
    m.entry("c").or_insert(json!(3));
    m.retain(|k, _| k != "b");
    assert_eq!(Value::Object(m), json!({"a": 2, "c": 3}));
}

/// A streaming read hands over what comes before an error, and bytes that
/// are not UTF-8 are an error where they start.
#[test]
fn streaming_reads_reach_the_cut() {
    use serde::de::{DeserializeSeed, Deserializer, MapAccess, Visitor};
    struct Keys<'k>(&'k mut Vec<String>);
    impl<'de> DeserializeSeed<'de> for Keys<'_> {
        type Value = ();
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_map(self)
        }
    }
    impl<'de> Visitor<'de> for Keys<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(k) = map.next_key::<String>()? {
                map.next_value::<serde::de::IgnoredAny>()?;
                self.0.push(k);
            }
            Ok(())
        }
    }
    let mut keys = Vec::new();
    let mut body = br#"{"a":1,"a":2,"b":"x"#.to_vec();
    body.push(0xc3);
    assert!(super::from_slice_seed(&body, Keys(&mut keys)).is_err());
    assert_eq!(keys, ["a", "a"]);
    let mut keys = Vec::new();
    super::from_slice_seed(br#" {"z":[1],"y":{}} "#, Keys(&mut keys)).unwrap();
    assert_eq!(keys, ["z", "y"]);
    assert!(super::from_slice_seed(br#"{} x"#, Keys(&mut Vec::new())).is_err());
}
