//! The API contract's checks of responses and of array parameters: an
//! undeclared status or Content-Type is schema drift; a `writeOnly` field
//! leaking in a JSON or NDJSON response is caught however it is spelled,
//! and a response that cannot be read on such an endpoint fails closed;
//! array parameters in every OpenAPI style are split, typed and checked
//! against their item schema.

use std::collections::BTreeMap;
use std::sync::Arc;

use wafi_core::api::{ContractRequest, DeviationKind, Operation, Spec};

fn spec() -> Spec {
    let doc = wafi_common::yaml::to_json(
        r#"
openapi: 3.0.3
info: {title: shop, version: "1"}
paths:
  /users/{id}:
    get:
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  name: {type: string}
                  password: {type: string, writeOnly: true}
                  profile:
                    type: object
                    properties:
                      token: {type: string, writeOnly: true}
        "404": {description: missing}
  /search:
    get:
      parameters:
        - name: ids
          in: query
          schema: {type: array, items: {type: string, format: uuid}}
          style: form
          explode: false
        - name: n
          in: query
          schema: {type: array, items: {type: integer, minimum: 1, maximum: 10}, maxItems: 3, uniqueItems: true}
          style: spaceDelimited
          explode: false
        - name: tag
          in: query
          schema: {type: array, items: {type: string, enum: [red, blue]}}
          style: pipeDelimited
          explode: false
        - name: flag
          in: query
          schema: {type: array, items: {type: boolean}}
          explode: true
      responses:
        "200":
          description: ok
          content:
            application/x-ndjson: {}
            application/json:
              schema:
                type: object
                properties:
                  secret: {type: string, writeOnly: true}
"#,
    )
    .unwrap();
    Spec::compile(&doc).unwrap()
}

fn operation(spec: &Spec, path: &str, query: &str) -> Result<Arc<Operation>, DeviationKind> {
    let claims = BTreeMap::new();
    spec.check_request(&ContractRequest {
        method: "GET",
        path,
        query,
        headers: &[],
        principal_id: None,
        principal_scopes: &[],
        principal_auth: None,
        claims: &claims,
        require_verified_principal: false,
        verified_client_cert: false,
    })
    .map(|m| m.operation)
    .map_err(|d| d.kind)
}

fn response(op: &Operation, status: u16, ct: &str, body: &str) -> Vec<DeviationKind> {
    op.check_response_contract(
        status,
        Some(ct).filter(|c| !c.is_empty()),
        Some(body.as_bytes()),
    )
    .into_iter()
    .map(|d| d.kind)
    .collect()
}

#[test]
fn response_status_and_type_are_held_to_the_description() {
    let spec = spec();
    let user = operation(&spec, "/users/1", "").unwrap();
    assert_eq!(
        response(&user, 200, "application/json", r#"{"name":"a"}"#),
        []
    );
    assert_eq!(response(&user, 404, "", ""), []);
    assert_eq!(
        response(&user, 200, "application/json; charset=utf-8", "{}"),
        []
    );
    assert_eq!(response(&user, 200, "APPLICATION/JSON", "{}"), []);
    assert_eq!(response(&user, 200, "application/problem+json", "{}"), []);
    assert_eq!(
        response(&user, 500, "application/json", "{}"),
        [DeviationKind::SchemaDrift]
    );
    assert_eq!(
        response(&user, 200, "text/html", "<p>"),
        [DeviationKind::SchemaDrift]
    );
}

#[test]
fn write_only_fields_never_leave_unnoticed() {
    let spec = spec();
    let user = operation(&spec, "/users/1", "").unwrap();
    let leak = [DeviationKind::WriteOnlyDataExposure];
    for body in [
        r#"{"name":"a","password":"p"}"#,
        r#"{"name":"a","password":"p"}"#,
        r#"{"profile":{"token":"t"}}"#,
        "\u{feff}{\"password\":\"p\"}",
        "  \n{\"password\":null}",
    ] {
        assert_eq!(
            response(&user, 200, "application/json", body),
            leak,
            "{body}"
        );
    }
    // A response that cannot be read on a writeOnly endpoint fails closed.
    for body in [r#"{"name":"a","password":"#, "{\"a\":"] {
        assert_eq!(
            response(&user, 200, "application/json", body),
            leak,
            "{body}"
        );
    }
    let deep = format!("{}1{}", "[".repeat(5000), "]".repeat(5000));
    assert_eq!(response(&user, 200, "application/json", &deep), leak);
    // Clean bodies, other fields named alike, and non-JSON are not leaks.
    for body in [
        r#"{"name":"password"}"#,
        r#"{"passwords":1}"#,
        r#"{"name":"a","profile":{"tokens":[]}}"#,
    ] {
        assert_eq!(response(&user, 200, "application/json", body), [], "{body}");
    }
    // NDJSON: any line.
    let search = operation(&spec, "/search", "").unwrap();
    assert_eq!(
        response(
            &search,
            200,
            "application/x-ndjson",
            "{\"a\":1}\n\n{\"secret\":\"s\"}\n"
        ),
        leak
    );
    assert_eq!(
        response(
            &search,
            200,
            "application/x-ndjson",
            "{\"a\":1}\n{\"b\":2}\n"
        ),
        []
    );
    assert_eq!(
        response(&search, 200, "application/x-ndjson", "{\"a\":1}\n{\"b\":\n"),
        leak
    );
}

#[test]
fn array_parameters_are_split_typed_and_checked() {
    let spec = spec();
    let uuid = "123e4567-e89b-12d3-a456-426614174000";
    for query in [
        format!("ids={uuid},{uuid}"),
        "n=1%202%203".to_string(),
        "tag=red|blue".to_string(),
        "flag=true&flag=false".to_string(),
        String::new(),
    ] {
        assert!(operation(&spec, "/search", &query).is_ok(), "{query}");
    }
    for query in [
        format!("ids={uuid},not-a-uuid"),
        format!("ids={uuid},{uuid}%27--"),
        "n=1%2011".to_string(),
        "n=0".to_string(),
        "n=1%202%203%204".to_string(),
        "n=2%202".to_string(),
        "n=1.5".to_string(),
        "n=x".to_string(),
        "tag=red|green".to_string(),
        "tag=red,blue".to_string(),
        "flag=yes".to_string(),
    ] {
        assert_eq!(
            operation(&spec, "/search", &query).err(),
            Some(DeviationKind::ParamValidation),
            "{query}"
        );
    }
}

#[test]
fn the_learned_contract_exports_names_never_values() {
    use wafi_core::api::Inventory;
    let inv = Inventory::new_at(1_700_000_000);
    let secret = "s3cr3t-T0KEN-value";
    let record = |path: &str, query: &str, status: u16, t: u64| {
        inv.record_detailed(
            100,
            "GET",
            path,
            query,
            Some("application/json"),
            &["authorization".to_string()],
            None,
            true,
            status,
            1_700_000_000 + t,
        );
    };
    for i in 0..30u64 {
        record(
            &format!("/v1/users/{}", 1000 + i),
            &format!("token={secret}&page={i}"),
            200,
            i,
        );
    }
    // Scanner noise is not part of the API.
    record("/wp-login.php", "", 404, 40);
    record("/v1/users/1/../../etc/passwd", "", 405, 41);
    let doc = inv.openapi("site");
    let text = doc.to_string();
    assert!(!text.contains(secret), "a query value was exported: {text}");
    assert!(
        !text.contains("wp-login") && !text.contains("passwd"),
        "{text}"
    );
    // The export is a contract the gateway can load and enforce.
    let spec = Spec::compile(&doc).unwrap();
    assert!(
        spec.find_operation("GET", "/v1/users/77").is_some(),
        "{text}"
    );
    assert!(spec.find_operation("GET", "/v1/orders").is_none());
}
