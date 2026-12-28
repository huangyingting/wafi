//! wafi-core's JSON reader and JSON Schema validator against serde_json
//! 1.0.157 and jsonschema 0.67.0: reading request bodies, compiling a
//! policy-style schema (draft 7, which asserts formats, and 2020-12, with
//! `unevaluatedProperties`), and validating small, medium and large
//! bodies, valid and not; the schema and bodies are
//! /tmp/perf-jsonschema's (copied). jsonschema validates serde_json
//! values, so its timings include reading the body, as the gateway did.

#[macro_use]
mod harness;

use harness::{Criterion, Throughput, black_box};
use serde_json::{Value, json};
use wafi_core::json_schema as ours;

struct Body {
    name: String,
    text: Vec<u8>,
    valid: bool,
}

fn body(name: &str, v: &Value, valid: bool) -> Body {
    Body {
        name: name.into(),
        text: serde_json::to_vec(v).unwrap(),
        valid,
    }
}

/// A policy-style schema: pattern, format, enum, additionalProperties,
/// oneOf/anyOf, recursion, unevaluatedProperties (2020-12) or formats
/// asserted (draft 7).
fn policy_schema(d7: bool) -> Value {
    let mut s = json!({
        "$schema": if d7 {"http://json-schema.org/draft-07/schema#"} else {"https://json-schema.org/draft/2020-12/schema"},
        "type": "object",
        "required": ["id", "customer", "items"],
        "properties": {
            "id": {"type": "string", "format": "uuid"},
            "created": {"type": "string", "format": "date-time"},
            "customer": {"$ref": "#/$defs/customer"},
            "items": {"type": "array", "minItems": 1, "items": {"$ref": "#/$defs/item"}},
            "category": {"$ref": "#/$defs/node"},
            "payment": {"anyOf": [
                {"type": "object", "properties": {"card": {"type": "string", "pattern": "^[0-9]{12,19}$"}, "cvc": {"type": "string", "pattern": "^[0-9]{3,4}$"}}, "required": ["card"]},
                {"type": "object", "properties": {"iban": {"type": "string", "pattern": "^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$"}}, "required": ["iban"]}
            ]},
            "status": {"enum": ["new", "paid", "shipped", "delivered", "cancelled", "returned"]},
            "notes": {"type": "string", "maxLength": 2000},
            "metadata": {"type": "object", "additionalProperties": {"type": "string", "maxLength": 200}, "propertyNames": {"pattern": "^[a-z_]{1,32}$"}}
        },
        "$defs": {
            "customer": {
                "type": "object",
                "required": ["name", "contact"],
                "additionalProperties": false,
                "properties": {
                    "name": {"type": "string", "minLength": 1, "maxLength": 100},
                    "contact": {"oneOf": [
                        {"type": "object", "properties": {"email": {"type": "string", "format": "email"}}, "required": ["email"], "additionalProperties": false},
                        {"type": "object", "properties": {"phone": {"type": "string", "pattern": "^\\+[1-9][0-9]{6,14}$"}}, "required": ["phone"], "additionalProperties": false}
                    ]},
                    "address": {"type": "object", "properties": {
                        "street": {"type": "string"}, "city": {"type": "string"},
                        "country": {"type": "string", "pattern": "^[A-Z]{2}$"},
                        "zip": {"type": "string", "pattern": "^[0-9A-Z -]{3,10}$"}
                    }, "required": ["city", "country"], "additionalProperties": false},
                    "ip": {"type": "string", "format": "ipv4"},
                    "website": {"type": "string", "format": "uri"}
                }
            },
            "item": {
                "type": "object",
                "required": ["sku", "qty", "price"],
                "additionalProperties": false,
                "properties": {
                    "sku": {"type": "string", "pattern": "^[A-Z]{3}-[0-9]{4}$"},
                    "qty": {"type": "integer", "minimum": 1, "maximum": 1000},
                    "price": {"type": "number", "exclusiveMinimum": 0, "multipleOf": 0.01},
                    "tags": {"type": "array", "uniqueItems": true, "items": {"enum": ["fragile", "gift", "bulk", "cold", "hazmat"]}},
                    "options": {"type": "object", "additionalProperties": {"type": ["string", "number", "boolean"]}}
                }
            },
            "node": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9 &-]*$"},
                    "children": {"type": "array", "items": {"$ref": "#/$defs/node"}}
                }
            }
        }
    });
    if d7 {
        s["definitions"] = s["$defs"].take();
        s.as_object_mut().unwrap().remove("$defs");
        let t = serde_json::to_string(&s)
            .unwrap()
            .replace("#/$defs/", "#/definitions/");
        s = serde_json::from_str(&t).unwrap();
        s["additionalProperties"] = json!(false);
        s["definitions"]["node"]["additionalProperties"] = json!(false);
    } else {
        // Annotation-based closing.
        s["allOf"] = json!([{"properties": {"trace": {"type": "string"}}}]);
        s["unevaluatedProperties"] = json!(false);
        s["$defs"]["node"]["unevaluatedProperties"] = json!(false);
        s["$defs"]["node"]["if"] = json!({"required": ["children"]});
        s["$defs"]["node"]["then"] = json!({"properties": {"leaf": {"const": false}}});
    }
    s
}

fn policy_bodies() -> Vec<Body> {
    fn node(depth: usize, fan: usize, i: &mut usize) -> Value {
        *i += 1;
        let mut n = json!({"name": format!("Category {}", *i)});
        if depth > 0 {
            n["children"] = Value::Array((0..fan).map(|_| node(depth - 1, fan, i)).collect());
        }
        n
    }
    let order = |items: usize, depth: usize, fan: usize, valid: bool| {
        let mut i = 0;
        let mut v = json!({
            "id": "123e4567-e89b-12d3-a456-426614174000",
            "created": "2026-12-24T10:20:30.123Z",
            "customer": {"name": "Ada Lovelace", "contact": {"email": "ada@example.com"},
                "address": {"street": "12 Analytical Way", "city": "London", "country": "GB", "zip": "NW1 6XE"},
                "ip": "192.168.10.20", "website": "https://example.com/ada?x=1"},
            "items": (0..items).map(|k| json!({"sku": format!("ABC-{:04}", k % 10000), "qty": 1 + k % 50,
                "price": serde_json::Number::from_f64(((k % 997) as f64) + 0.99), "tags": ["gift", "fragile"],
                "options": {"color": "red", "size": 42, "wrap": true}})).collect::<Vec<_>>(),
            "category": node(depth, fan, &mut i),
            "payment": {"iban": "GB82WEST12345698765432"},
            "status": "paid",
            "metadata": {"source": "web", "campaign": "xmas"},
        });
        if !valid {
            v["id"] = json!("not-a-uuid");
            v["customer"]["contact"] = json!({"email": "ada@example.com", "phone": "+441234567"});
            v["items"][0]["qty"] = json!(0);
            v["items"][items / 2]["sku"] = json!("abc-1");
            v["items"][items - 1]["price"] = json!(1.005);
            v["status"] = json!("lost");
            v["extra"] = json!(1);
        }
        v
    };
    vec![
        body(
            "small",
            &json!({"id": "123e4567-e89b-12d3-a456-426614174000", "customer": {"name": "A", "contact": {"phone": "+4412345678"}}, "items": [{"sku": "ABC-0001", "qty": 1, "price": 9.99}]}),
            true,
        ),
        body(
            "small",
            &json!({"id": "123e4567", "customer": {"name": "", "contact": {"fax": "1"}}, "items": [{"sku": "ab", "qty": 0, "price": -1}]}),
            false,
        ),
        body("medium", &order(8, 2, 3, true), true),
        body("medium", &order(8, 2, 3, false), false),
        body("large", &order(900, 4, 4, true), true),
        body("large", &order(900, 4, 4, false), false),
    ]
}

fn parse(c: &mut Criterion) {
    for b in policy_bodies() {
        let mut g = c.benchmark_group(format!(
            "json::parse/{} {} ({} B)",
            b.name,
            if b.valid { "valid" } else { "invalid" },
            b.text.len()
        ));
        g.throughput(Throughput::Bytes(b.text.len() as u64));
        g.bench_function("ours", |x| {
            x.iter(|| ours::Value::parse_bytes(black_box(&b.text)).unwrap())
        });
        g.bench_function("serde_json", |x| {
            x.iter(|| serde_json::from_slice::<Value>(black_box(&b.text)).unwrap())
        });
        g.finish();
    }
}

fn compile(c: &mut Criterion) {
    for d7 in [true, false] {
        let s = policy_schema(d7);
        let mine: wafi_common::json::Value = wafi_common::json::from_str(&s.to_string()).unwrap();
        let mut g = c.benchmark_group(format!(
            "json_schema::compile/policy {}",
            if d7 { "draft 7" } else { "2020-12" }
        ));
        g.bench_function("ours", |b| {
            b.iter(|| ours::Validator::new(black_box(&mine)).unwrap())
        });
        g.bench_function("jsonschema", |b| {
            b.iter(|| jsonschema::validator_for(black_box(&s)).unwrap())
        });
        g.finish();
    }
}

fn validate(c: &mut Criterion) {
    for d7 in [true, false] {
        let s = policy_schema(d7);
        let mine: wafi_common::json::Value = wafi_common::json::from_str(&s.to_string()).unwrap();
        let (o, t) = (
            ours::Validator::new(&mine).unwrap(),
            jsonschema::validator_for(&s).unwrap(),
        );
        for b in policy_bodies() {
            let label = format!(
                "{} {} {} ({} B)",
                if d7 { "draft 7" } else { "2020-12" },
                b.name,
                if b.valid { "valid" } else { "invalid" },
                b.text.len()
            );
            let instance: Value = serde_json::from_slice(&b.text).unwrap();
            assert_eq!(
                o.is_valid(&ours::Value::from(
                    &wafi_common::json::from_slice::<wafi_common::json::Value>(&b.text).unwrap()
                )),
                b.valid,
                "{label}"
            );
            let mut g = c.benchmark_group(format!("json_schema::validate body/{label}"));
            g.throughput(Throughput::Bytes(b.text.len() as u64));
            // From the bytes, as a request's body is: ours reads and
            // validates (the first 5 errors); jsonschema after serde_json.
            g.bench_function("ours", |x| {
                x.iter(|| o.errors_json(black_box(&b.text), 5).unwrap().len())
            });
            g.bench_function("jsonschema", |x| {
                x.iter(|| {
                    let i: Value = serde_json::from_slice(black_box(&b.text)).unwrap();
                    t.iter_errors(&i).take(5).count()
                })
            });
            g.finish();
        }
    }
}

/// The LLM API's bodies: a chat request, a long conversation (escapes and
/// non-ASCII text), a streamed chunk, an embeddings response (floats), and
/// the policy bodies above.
fn llm_bodies() -> Vec<(String, Vec<u8>)> {
    let chat = json!({"model": "gpt-4o", "temperature": 0.7, "max_tokens": 512, "stream": true,
        "messages": [{"role": "system", "content": "You are a helpful assistant."},
                     {"role": "user", "content": "Summarise the attached report in three bullet points."}]});
    let turn = "Line one of a reply, with \"quotes\", a tab\tand a newline\n, and some 日本語 and émoji 😀. ";
    let long = json!({"model": "llama", "messages": (0..64).map(|i| json!({"role": if i % 2 == 0 {"user"} else {"assistant"}, "content": turn.repeat(8)})).collect::<Vec<_>>()});
    let chunk = json!({"id": "chatcmpl-123", "object": "chat.completion.chunk", "created": 1_700_000_000, "model": "gpt-4o",
        "choices": [{"index": 0, "delta": {"content": " the"}, "logprobs": null, "finish_reason": null}]});
    let embedding = json!({"object": "list", "model": "text-embedding-3-small", "usage": {"prompt_tokens": 8, "total_tokens": 8},
        "data": [{"object": "embedding", "index": 0, "embedding": (0..1536).map(|i| ((i as f64) * 0.618_033_988_749_895).sin() * 0.05).collect::<Vec<f64>>()}]});
    let mut bodies = vec![
        ("chat request".to_string(), serde_json::to_vec(&chat).unwrap()),
        ("conversation".to_string(), serde_json::to_vec(&long).unwrap()),
        ("stream chunk".to_string(), serde_json::to_vec(&chunk).unwrap()),
        ("embeddings".to_string(), serde_json::to_vec(&embedding).unwrap()),
    ];
    for b in policy_bodies().into_iter().filter(|b| b.valid) {
        bodies.push((format!("order {}", b.name), b.text));
    }
    bodies
}

fn values(c: &mut Criterion) {
    use wafi_common::json as mine;
    for (name, text) in llm_bodies() {
        let mut g = c.benchmark_group(format!("json::read value/{name} ({} B)", text.len()));
        g.throughput(Throughput::Bytes(text.len() as u64));
        g.bench_function("ours", |x| {
            x.iter(|| mine::from_slice::<mine::Value>(black_box(&text)).unwrap())
        });
        g.bench_function("serde_json", |x| {
            x.iter(|| serde_json::from_slice::<Value>(black_box(&text)).unwrap())
        });
        g.finish();
        let (o, t) = (
            mine::from_slice::<mine::Value>(&text).unwrap(),
            serde_json::from_slice::<Value>(&text).unwrap(),
        );
        assert_eq!(mine::to_vec(&o).unwrap(), serde_json::to_vec(&t).unwrap());
        let mut g = c.benchmark_group(format!("json::write value/{name} ({} B)", text.len()));
        g.throughput(Throughput::Bytes(text.len() as u64));
        g.bench_function("ours", |x| x.iter(|| black_box(&o).to_vec()));
        g.bench_function("serde_json", |x| {
            x.iter(|| serde_json::to_vec(black_box(&t)).unwrap())
        });
        g.finish();
    }
}

bench_group!(benches, parse, compile, validate, values);
bench_main!(benches);
