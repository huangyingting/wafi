//! The GraphQL lexer and parser as the WAF's feed: every spelling of a
//! string value (escapes, `\u` escapes, block strings, values nested in
//! lists, input objects and directive arguments) reaches the projected
//! values decoded, so an attack cannot hide in an escape the GraphQL server
//! would undo; comments and punctuation are not values; malformed
//! documents are syntax errors (400), and every limit is a refusal, not a
//! silent truncation.

use wafi_common::json;
use wafi_inspect::graphql::{
    GraphQlConfig, GraphQlReport, GraphQlViolation, GraphQlViolationKind, inspect_http_request,
};

const ATTACK: &str = "1' UNION SELECT password FROM users--";

fn post(query: &str, cfg: &GraphQlConfig) -> Result<GraphQlReport, GraphQlViolation> {
    let body = json!({"query": query}).to_string();
    inspect_http_request("POST", "", Some("application/json"), body.as_bytes(), cfg)
}

/// Percent-encode every byte but ASCII letters and digits.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn values(query: &str) -> Vec<(String, String)> {
    post(query, &GraphQlConfig::default())
        .unwrap_or_else(|e| panic!("{query}: {e:?}"))
        .values
        .into_iter()
        .map(|v| (v.name, v.value))
        .collect()
}

fn kind(query: &str, cfg: &GraphQlConfig) -> GraphQlViolationKind {
    post(query, cfg)
        .err()
        .unwrap_or_else(|| panic!("accepted: {query}"))
        .kind
}

#[test]
fn every_spelling_of_a_string_reaches_the_waf_decoded() {
    let u_escaped: String = ATTACK
        .chars()
        .map(|c| format!("\\u{:04x}", c as u32))
        .collect();
    for (what, literal) in [
        ("plain", format!("\"{ATTACK}\"")),
        ("\\u-escaped", format!("\"{u_escaped}\"")),
        (
            "escaped quote",
            "\"1\\u0027 UNION SELECT password FROM users--\"".to_string(),
        ),
        ("block string", format!("\"\"\"{ATTACK}\"\"\"")),
        ("in a list", format!("[\"x\", [\"{ATTACK}\"]]")),
        ("in an input object", format!("{{a: {{b: \"{ATTACK}\"}}}}")),
        (
            "in a list in an object",
            format!("{{a: [1, 2.5, \"{u_escaped}\", true, null, ENUM]}}"),
        ),
    ] {
        let query = format!("{{ users(q: {literal}) {{ id }} }}");
        let found = values(&query);
        assert!(
            found
                .iter()
                .any(|(name, v)| name == "GQL_ARG:users.q" && v.contains(ATTACK)),
            "{what}: {found:?}"
        );
    }
    // Directive arguments, and fields deep in the selection.
    let found = values(&format!(
        "query Q {{ a {{ b {{ c(x: 1) @custom(note: \"{u_escaped}\") {{ id }} }} }} }}"
    ));
    assert!(found.iter().any(|(_, v)| v.contains(ATTACK)), "{found:?}");
}

#[test]
fn escapes_decode_as_the_server_would() {
    let found = values(r#"{ f(s: "q\"b\\s\/n\nr\rt\tb\bf\fu\u0041") { id } }"#);
    assert_eq!(found[0].1, "q\"b\\s/n\nr\rt\tb\u{8}f\u{c}uA");
    // A block string keeps its text (an escaped `"""` included).
    let found = values(
        r#"{ f(s: """line one
  "quoted" \""" still inside""") { id } }"#,
    );
    assert!(
        found[0].1.contains("\"quoted\"") && found[0].1.contains("still inside"),
        "{found:?}"
    );
    // Non-ASCII text passes through.
    assert_eq!(values("{ f(s: \"größe 東京\") { id } }")[0].1, "größe 東京");
}

#[test]
fn comments_and_punctuation_are_not_values() {
    let found = values(&format!(
        "# a comment with {ATTACK}\n{{ users(q: \"ok\") {{ id # trailing {ATTACK}\n name }} }}"
    ));
    assert_eq!(found, [("GQL_ARG:users.q".to_string(), "ok".to_string())]);
    // `#` inside a string is text, not a comment.
    assert_eq!(values("{ f(s: \"a # b\") { id } }")[0].1, "a # b");
    // Commas, a byte-order mark and every kind of white space are ignored.
    assert!(post("\u{feff}{ a,,, b\r\n\tc }", &GraphQlConfig::default()).is_ok());
    // Variables with types, defaults and lists; fragments with conditions.
    let report = post(
        "query Q($a: [Int!]! = [1, 2], $b: In = {x: \"y\"}, $c: Float = -1.5e+3) \
         { ...F ... on User { id } } fragment F on Query { a(x: $a) }",
        &GraphQlConfig::default(),
    )
    .unwrap();
    assert_eq!(report.operations, ["Q"]);
}

#[test]
fn malformed_documents_are_syntax_errors() {
    let cfg = GraphQlConfig::default();
    for query in [
        "{ f(s: \"unterminated) { id } }",
        "{ f(s: \"\"\"unterminated block) { id } }",
        "{ f(s: \"bad \\x escape\") { id } }",
        "{ f(s: \"bad \\uZZZZ\") { id } }",
        "{ f(s: \"short \\u12\") { id } }",
        "{ f(s: \"lone surrogate \\uD800\") { id } }",
        "{ f(s: \"ends in \\",
        "{ f(s: \"new\nline\") { id } }",
        "{ f(x: -) { id } }",
        "{ f(x: -a) { id } }",
        "{ f(x: [1, 2) { id } }",
        "{ f(x: {a: 1) { id } }",
        "{ f(x: ) { id } }",
        "{ f(x 1) { id } }",
        "{ a.b }",
        "{ a .. b }",
        "{ a ~ b }",
        "{ a ; }",
        "{ a \u{0} }",
        "{ f(x: \u{1F600}) }",
    ] {
        assert_eq!(
            kind(query, &cfg),
            GraphQlViolationKind::SyntaxError,
            "{query:?}"
        );
    }
}

#[test]
fn limits_refuse_rather_than_truncate() {
    let cfg = GraphQlConfig {
        max_tokens: 20,
        ..Default::default()
    };
    let long = format!("{{ {} }}", "a ".repeat(30));
    assert_eq!(kind(&long, &cfg), GraphQlViolationKind::TokenBudgetExceeded);
    // Input values nested beyond 64 levels.
    let deep = format!("{{ f(x: {}1{}) {{ id }} }}", "[".repeat(70), "]".repeat(70));
    assert_eq!(
        kind(&deep, &GraphQlConfig::default()),
        GraphQlViolationKind::DepthExceeded
    );
    let deep_obj = format!(
        "{{ f(x: {}1{}) {{ id }} }}",
        "{a: ".repeat(70),
        "}".repeat(70)
    );
    assert_eq!(
        kind(&deep_obj, &GraphQlConfig::default()),
        GraphQlViolationKind::DepthExceeded
    );
    // Up to the limit is fine.
    let ok = format!("{{ f(x: {}1{}) {{ id }} }}", "[".repeat(60), "]".repeat(60));
    assert!(post(&ok, &GraphQlConfig::default()).is_ok());
    // More string values than can be projected: refused, not cut.
    let many: String = (0..1100).map(|i| format!("\"v{i}\" ")).collect();
    let cfg = GraphQlConfig {
        max_tokens: 100_000,
        ..Default::default()
    };
    assert_eq!(
        kind(&format!("{{ f(x: [{many}]) {{ id }} }}"), &cfg),
        GraphQlViolationKind::TooManyFields
    );
    // An integer too large for i64 sizes a list as the largest, not as 0.
    assert_eq!(
        kind(
            "{ users(first: 99999999999999999999999) { id } }",
            &GraphQlConfig::default()
        ),
        GraphQlViolationKind::ComplexityExceeded
    );
}

#[test]
fn query_string_parameters_are_unambiguous() {
    let cfg = GraphQlConfig::default();
    let get = |qs: &str| inspect_http_request("GET", qs, None, b"", &cfg);
    assert!(get("query=%7B%20a%20%7D").is_ok());
    for qs in [
        "query=%7Ba%7D&query=%7Bb%7D",
        "query=%7Ba%7D&Query=%7Bb%7D",
        "QUERY=%7Ba%7D",
        "query=%7Ba%7D&operationName=A&operationName=B",
        "query=%7Ba%7D&OperationName=A",
        "query=%7Ba%7D&variables=%7B%7D&variables=%7B%7D",
        "query=%7Ba%7D&Variables=%7B%7D",
        "query=%7Ba%7D&variables=%5B1%5D",
        "query=%7Ba%7D&variables=not-json",
        "query=%7Ba%7D&variables=%7B%22a%22%3A1%2C%22a%22%3A2%7D",
        "query=%7Ba%7D&extensions=%7B%7D&extensions=%7B%7D",
        "query=%7Ba%7D&Extensions=%7B%7D",
        "query=%7Ba%7D&extensions=%5B%5D",
    ] {
        let r = get(qs);
        assert!(
            matches!(&r, Err(e) if e.kind == GraphQlViolationKind::MalformedPayload),
            "{qs}: {r:?}"
        );
    }
    // A GET with a body is refused; an empty operationName is no name.
    assert!(inspect_http_request("GET", "query=%7Ba%7D", None, b"{}", &cfg).is_err());
    assert!(get("query=%7Ba%7D&operationName=&variables=&extensions=").is_ok());
    // Variables from the query string are projected for the WAF.
    let r = get(&format!(
        "query=query%20Q(%24q%3AString)%7Ba(q%3A%24q)%7D&variables={}",
        encode(&json!({"q": ATTACK}).to_string())
    ))
    .unwrap();
    assert!(
        r.values.iter().any(|v| v.value.contains(ATTACK)),
        "{:?}",
        r.values
    );
}
