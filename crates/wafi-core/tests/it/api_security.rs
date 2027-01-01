//! End-to-end Contract-Driven API Security test suite (Issues #149, #169, #141, #82).
//!
//! Zero-rule-fitting validation: every test declares only a clean, generic
//! OpenAPI 3.x contract (no CVE signatures or app-specific keyword lists) and
//! verifies that benign traffic produces 0 false positives while real 2020–2026
//! API/IDOR/Auth-Bypass/Mass-Assignment/Shadow/Zombie CVE patterns are caught
//! purely as structured `ContractDeviation`s.

use std::collections::BTreeMap;
use std::net::IpAddr;
use wafi_common::json;
use wafi_core::api::{
    ActorIdentity, ApiConfig, BolaConfig, BolaReason, ContractRequest, CustomEndpointSpec,
    CustomParamSpec, DeviationKind, Inventory, MiniHll, Mode, ProvenanceBloom, SiteApi, Spec,
    extract_object_access, template_to_path_regex,
};

fn compile_yaml(yaml: &str) -> Spec {
    let doc = wafi_common::yaml::to_json(yaml).expect("valid yaml");
    Spec::compile(&doc).expect("valid openapi")
}

#[test]
fn path_trie_literal_precedence_and_deep_path_stack_safety() {
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: shop, version: "1"}
servers: [{url: "https://api.example.com/v1"}]
paths:
  /orders/{id}:
    get: {}
  /orders/{id}/items:
    get: {}
  /orders/mine:
    get: {}
"##,
    );
    // Literal `/orders/mine` wins over `/orders/{id}`.
    assert_eq!(
        spec.check("GET", "/v1/orders/mine", "").unwrap().template,
        "/v1/orders/mine"
    );
    // Backtracking: `/orders/mine/items` still falls back to `/orders/{id}/items`!
    assert_eq!(
        spec.check("GET", "/v1/orders/mine/items", "")
            .unwrap()
            .template,
        "/v1/orders/{id}/items"
    );
    // Trailing slash equivalence.
    assert_eq!(
        spec.check("GET", "/v1/orders/42/", "").unwrap().template,
        "/v1/orders/{id}"
    );
    // Hostile 500-segment deep path on a 2 MiB tokio-sized thread must not overflow stack.
    let deep = "/a".repeat(500);
    let h = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let err = spec.check("GET", &deep, "").unwrap_err();
            assert_eq!(err.status, 404);
        })
        .unwrap();
    h.join().unwrap();
}

#[test]
fn typed_parameter_validation_path_query_header_cookie() {
    // Issue #141: typed OpenAPI parameter validation across all 4 locations.
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: typed, version: "1"}
paths:
  /accounts/{account_uuid}/orders/{order_id}:
    get:
      parameters:
        - name: account_uuid
          in: path
          required: true
          schema: {type: string, format: uuid}
        - name: order_id
          in: path
          required: true
          schema: {type: integer, minimum: 1, maximum: 999999}
        - name: page
          in: query
          schema: {type: integer, minimum: 1, x-wafi-pagination: true}
        - name: status
          in: query
          schema: {type: string, enum: [open, closed]}
        - name: x-tenant
          in: header
          required: true
          schema: {type: string, pattern: "^[a-z0-9-]{3,16}$"}
        - name: region
          in: cookie
          schema: {type: string, enum: [us, eu, ap]}
"##,
    );
    let claims = BTreeMap::new();
    let ok_headers = vec![
        ("x-tenant".to_string(), "acme-01".to_string()),
        ("cookie".to_string(), "region=ap; other=1".to_string()),
    ];
    let ok_req = ContractRequest {
        method: "GET",
        path: "/accounts/3f2504e0-4f89-11d3-9a0c-0305e82c3301/orders/42",
        query: "page=2&status=open",
        headers: &ok_headers,
        principal_id: None,
        principal_scopes: &[],
        principal_auth: None,
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    };
    let matched = spec.check_request(&ok_req).expect("valid typed params");
    // Contract-native ObjectSlots: `account_uuid` and `order_id` are slots;
    // `page` (x-wafi-pagination) and `status` (enum) are NOT slots!
    let slot_names: Vec<&str> = matched
        .operation
        .object_slots
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(slot_names, vec!["account_uuid", "order_id"]);

    // Bad UUID format rejected.
    let bad_uuid = ContractRequest {
        path: "/accounts/not-a-uuid/orders/42",
        ..ok_req
    };
    assert_eq!(
        spec.check_request(&bad_uuid).unwrap_err().kind,
        DeviationKind::ParamValidation
    );

    // Out-of-range integer path param rejected.
    let bad_int = ContractRequest {
        path: "/accounts/3f2504e0-4f89-11d3-9a0c-0305e82c3301/orders/0",
        ..ok_req
    };
    assert_eq!(
        spec.check_request(&bad_int).unwrap_err().kind,
        DeviationKind::ParamValidation
    );

    // Invalid enum value rejected.
    let bad_enum = ContractRequest {
        query: "page=1&status=deleted",
        ..ok_req
    };
    assert_eq!(
        spec.check_request(&bad_enum).unwrap_err().kind,
        DeviationKind::ParamValidation
    );

    // Missing required header rejected.
    let no_hdr = ContractRequest {
        headers: &[],
        ..ok_req
    };
    assert_eq!(
        spec.check_request(&no_hdr).unwrap_err().kind,
        DeviationKind::ParamValidation
    );

    // Bad cookie enum rejected.
    let bad_cookie_hdrs = vec![
        ("x-tenant".to_string(), "acme-01".to_string()),
        ("cookie".to_string(), "region=mars".to_string()),
    ];
    let bad_cookie = ContractRequest {
        headers: &bad_cookie_hdrs,
        ..ok_req
    };
    assert_eq!(
        spec.check_request(&bad_cookie).unwrap_err().kind,
        DeviationKind::ParamValidation
    );
}

#[test]
fn auth_contract_bfla_and_unauth_cve_blocking() {
    // Generic OpenAPI contract requiring auth by default, explicit `security: []`
    // for public healthcheck, and `admin:write` scope for admin delete (BFLA API5).
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: portal, version: "1"}
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
paths:
  /health:
    get:
      security: []
  /api/v1/profile:
    get: {}
  /api/v1/admin/users/{id}:
    delete:
      security:
        - bearerAuth: ["admin:write"]
"##,
    );
    let claims = BTreeMap::new();
    let scopes_user = vec!["profile:read".to_string()];
    let scopes_admin = vec!["admin:write".to_string()];

    // Public endpoint works unauthenticated.
    assert!(
        spec.check_request(&ContractRequest {
            method: "GET",
            path: "/health",
            query: "",
            headers: &[],
            principal_id: None,
            principal_scopes: &[],
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .is_ok()
    );

    // Unauthenticated call to protected endpoint -> 401 AuthViolation (API2).
    let err = spec
        .check_request(&ContractRequest {
            method: "GET",
            path: "/api/v1/profile",
            query: "",
            headers: &[],
            principal_id: None,
            principal_scopes: &[],
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .unwrap_err();
    assert_eq!(err.kind, DeviationKind::AuthViolation);
    assert_eq!(err.status, 401);

    // Unauthenticated CVE-2020-10148 (SolarWinds Orion API Auth Bypass) shadow route -> 404 UnknownEndpoint.
    let cve_err = spec
        .check_request(&ContractRequest {
            method: "GET",
            path: "/web.config.i18n.ashx",
            query: "l=vkqoq&v=vkqoq",
            headers: &[],
            principal_id: None,
            principal_scopes: &[],
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .unwrap_err();
    assert_eq!(cve_err.kind, DeviationKind::UnknownEndpoint);
    assert_eq!(cve_err.status, 404);

    // Regular authenticated user trying admin DELETE -> 403 BflaScopeViolation (API5)!
    let bfla = spec
        .check_request(&ContractRequest {
            method: "DELETE",
            path: "/api/v1/admin/users/99",
            query: "",
            headers: &[],
            principal_id: Some("user-101"),
            principal_scopes: &scopes_user,
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .unwrap_err();
    assert_eq!(bfla.kind, DeviationKind::BflaScopeViolation);
    assert_eq!(bfla.status, 403);

    // Admin with `admin:write` succeeds.
    assert!(
        spec.check_request(&ContractRequest {
            method: "DELETE",
            path: "/api/v1/admin/users/99",
            query: "",
            headers: &[],
            principal_id: Some("admin-1"),
            principal_scopes: &scopes_admin,
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .is_ok()
    );
}

#[test]
fn one_shot_bola_claim_binding_and_param_location_conflict() {
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: bank, version: "1"}
paths:
  /v1/users/{userId}/orders/{orderId}:
    put:
      parameters:
        - name: userId
          in: path
          required: true
          x-wafi-bind: "principal.sub"
          x-wafi-bind-bypass-scopes: ["admin"]
          schema: {type: string}
        - name: orderId
          in: path
          required: true
          schema: {type: integer}
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                orderId: {type: integer}
                note: {type: string}
  /v1/progress:
    get:
      parameters:
        - name: user_id
          in: query
          required: true
          x-wafi-object-id: true
          schema: {type: integer}
"##,
    );
    let claims = BTreeMap::new();
    let user_scopes: Vec<String> = vec![];
    let admin_scopes = vec!["admin".to_string()];

    // 1. Legitimate user accesses own `{userId}` -> Allowed.
    let matched = spec
        .check_request(&ContractRequest {
            method: "PUT",
            path: "/v1/users/101/orders/555",
            query: "",
            headers: &[],
            principal_id: Some("101"),
            principal_scopes: &user_scopes,
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .expect("own userId allowed");

    // 2. 1-shot BOLA: user 101 tries user 102 ONCE -> immediate 403 ClaimBindingMismatch!
    let oneshot = spec
        .check_request(&ContractRequest {
            method: "PUT",
            path: "/v1/users/102/orders/555",
            query: "",
            headers: &[],
            principal_id: Some("101"),
            principal_scopes: &user_scopes,
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .unwrap_err();
    assert_eq!(oneshot.kind, DeviationKind::ClaimBindingMismatch);
    assert_eq!(oneshot.status, 403);
    assert_eq!(oneshot.signal, "bola_suspect");

    // 3. Admin bypass scope can access user 102 legitimately.
    assert!(
        spec.check_request(&ContractRequest {
            method: "PUT",
            path: "/v1/users/102/orders/555",
            query: "",
            headers: &[],
            principal_id: Some("admin-0"),
            principal_scopes: &admin_scopes,
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .is_ok()
    );

    // 4. Cloudflare BOLA Parameter Pollution (path vs query value conflict):
    //    `PUT /v1/users/101/orders/555?orderId=999`
    let polluted_q = spec
        .check_request(&ContractRequest {
            method: "PUT",
            path: "/v1/users/101/orders/555",
            query: "orderId=999",
            headers: &[],
            principal_id: Some("101"),
            principal_scopes: &user_scopes,
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .unwrap_err();
    assert_eq!(polluted_q.kind, DeviationKind::ParamLocationConflict);
    assert_eq!(polluted_q.signal, "bola_suspect");

    // 5. HPP query parameter conflict (`?user_id=101&user_id=102`):
    let polluted_hpp = spec
        .check_request(&ContractRequest {
            method: "GET",
            path: "/v1/progress",
            query: "user_id=101&user_id=102",
            headers: &[],
            principal_id: Some("101"),
            principal_scopes: &user_scopes,
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .unwrap_err();
    assert_eq!(polluted_hpp.kind, DeviationKind::ParamLocationConflict);

    // 6. Body-vs-Path parameter location conflict (`orderId=555` in path, `orderId=999` in JSON):
    let body_conflict = matched
        .operation
        .check_body_contract(
            Some("application/json"),
            br#"{"orderId":999,"note":"tamper"}"#,
            &matched.path_values,
            &matched.query_values,
        )
        .unwrap_err();
    assert_eq!(body_conflict.kind, DeviationKind::ParamLocationConflict);
    assert_eq!(body_conflict.signal, "bola_suspect");
}

#[test]
fn bopla_readonly_mass_assignment_and_writeonly_data_exposure() {
    // OWASP API3 (BOPLA): blocks Mass Assignment (like CVE-2020-10257 `role=administrator`)
    // and flags Excessive Data Exposure (`writeOnly: true` fields leaked in responses).
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: accounts, version: "1"}
paths:
  /v1/users/me:
    patch:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                display_name: {type: string}
                role: {type: string, readOnly: true}
                profile:
                  type: object
                  properties:
                    is_admin: {type: boolean, readOnly: true}
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  display_name: {type: string}
                  password_hash: {type: string, writeOnly: true}
"##,
    );
    let op = spec.check("PATCH", "/v1/users/me", "").unwrap();

    // Legitimate update succeeds.
    assert!(
        op.check_body_contract(
            Some("application/json"),
            br#"{"display_name":"Alice"}"#,
            &[],
            &[]
        )
        .is_ok()
    );

    // Top-level readOnly Mass Assignment (`role: "administrator"`) denied!
    let ma = op
        .check_body_contract(
            Some("application/json"),
            br#"{"display_name":"Alice","role":"administrator"}"#,
            &[],
            &[],
        )
        .unwrap_err();
    assert_eq!(ma.kind, DeviationKind::ReadOnlyMassAssignment);
    assert_eq!(ma.status, 400);

    // Nested readOnly Mass Assignment (`profile.is_admin: true`) denied!
    let nested_ma = op
        .check_body_contract(
            Some("application/json"),
            br#"{"profile":{"is_admin":true}}"#,
            &[],
            &[],
        )
        .unwrap_err();
    assert_eq!(nested_ma.kind, DeviationKind::ReadOnlyMassAssignment);

    // Duplicate JSON key smuggling rejected!
    let dup = op
        .check_body_contract(
            Some("application/json"),
            br#"{"display_name":"a","display_name":"b"}"#,
            &[],
            &[],
        )
        .unwrap_err();
    assert_eq!(dup.kind, DeviationKind::ParamValidation);

    // Response-side BOPLA: leaking `writeOnly: true` field (`password_hash`) caught!
    let resp_devs = op.check_response_contract(
        200,
        Some("application/json"),
        Some(br#"{"display_name":"Alice","password_hash":"$2b$12$secret"}"#),
    );
    assert!(
        resp_devs
            .iter()
            .any(|d| d.kind == DeviationKind::WriteOnlyDataExposure),
        "expected WriteOnlyDataExposure, got {resp_devs:?}"
    );

    // Undeclared response status code (e.g. 500) caught as SchemaDrift.
    let status_devs = op.check_response_contract(500, Some("application/json"), None);
    assert!(
        status_devs
            .iter()
            .any(|d| d.kind == DeviationKind::SchemaDrift)
    );
}

#[test]
fn bola_real_2020_2026_cve_patterns_adaptive_baseline_and_allowlist() {
    // Clean OpenAPI contract covering real-world endpoint shapes from:
    // - CVE-2024-9617 (Danswer path IDOR): GET /api/chat/get-chat-session/{session_id}
    // - CVE-2024-33939 (Masteriyo query IDOR): GET /wp-json/masteriyo/v1/course-progress?user_id=...
    // - CVE-2024-6188 (TrakSYS query IDOR): GET /TS/export/pagedefinition?ID=...
    // - Sensitive low-cardinality route: GET /v1/users/{id}/cards (normal P99 = 1)
    // - High-cardinality catalog route: GET /v1/products/{id} (normal P99 = 40)
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: real-apps, version: "1"}
paths:
  /api/chat/get-chat-session/{session_id}:
    get:
      parameters:
        - {name: session_id, in: path, required: true, schema: {type: integer}}
        - {name: is_shared, in: query, schema: {type: boolean}}
  /wp-json/masteriyo/v1/course-progress:
    get:
      parameters:
        - {name: user_id, in: query, required: true, x-wafi-object-id: true, schema: {type: integer}}
  /TS/export/pagedefinition:
    get:
      parameters:
        - {name: ID, in: query, required: true, x-wafi-object-id: true, schema: {type: integer}}
  /v1/users/{id}/cards:
    get:
      parameters:
        - {name: id, in: path, required: true, schema: {type: string, format: uuid}}
  /v1/products/{id}:
    get:
      x-wafi-bola: {distinct_ids: 150}
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
"##,
    );

    let cfg = ApiConfig {
        mode: Mode::Block,
        bola: Some(BolaConfig {
            mode: Mode::Block,
            window_secs: 300,
            distinct_ids: 25,
            sequential_hits: 8,
            probe_min_distinct: 10,
            denied_ratio: 0.5,
            adaptive_baseline: true,
            baseline_min_samples: 20,
            baseline_sigma: 4.0,
            allow_actors: vec!["svc-etl".to_string(), "10.0.0.0/8".to_string()],
            ..Default::default()
        }),
        ..Default::default()
    };
    let site_api = SiteApi::with_spec(cfg, Some(spec)).unwrap();
    let spec = site_api.current_spec().unwrap();
    let bola = site_api.bola.as_ref().unwrap();
    let now = 1_700_000_000u64;
    let attacker_ip: IpAddr = "203.0.113.50".parse().unwrap();
    let attacker = ActorIdentity::resolve(Some("user-evil"), None, &[], attacker_ip, None);

    // 1. CVE-2024-9617 (Danswer sequential path IDOR): enumerating sessions 1..=12
    let chat_op = spec
        .find_operation("GET", "/api/chat/get-chat-session/1")
        .unwrap();
    let mut path_alert = None;
    for sid in 1u64..=12 {
        let path = format!("/api/chat/get-chat-session/{sid}");
        let access = extract_object_access(
            "GET",
            &path,
            "is_shared=true",
            &[],
            Some(&chat_op),
            Some("user-evil"),
            &[],
        )
        .unwrap();
        if let Some(a) = bola.observe(&attacker, &access, 200, None, now) {
            path_alert = Some(a);
            break;
        }
    }
    let pa = path_alert.expect("CVE-2024-9617 sequential path IDOR must trigger");
    assert_eq!(pa.reason, BolaReason::SequentialTraversal);
    // Subsequent call from same attacker in the window is actively blocked!
    let next_access = extract_object_access(
        "GET",
        "/api/chat/get-chat-session/99",
        "",
        &[],
        Some(&chat_op),
        Some("user-evil"),
        &[],
    )
    .unwrap();
    assert!(bola.check_blocked(&attacker, &next_access, now).is_some());

    // 2. CVE-2024-33939 (Masteriyo query-parameter sequential IDOR): `?user_id=1..=12`
    let masteriyo_op = spec
        .find_operation("GET", "/wp-json/masteriyo/v1/course-progress")
        .unwrap();
    let mut query_alert = None;
    for uid in 1u64..=12 {
        let q = format!("user_id={uid}");
        let access = extract_object_access(
            "GET",
            "/wp-json/masteriyo/v1/course-progress",
            &q,
            &[],
            Some(&masteriyo_op),
            Some("user-evil"),
            &[],
        )
        .unwrap();
        if let Some(a) = bola.observe(&attacker, &access, 200, None, now) {
            query_alert = Some(a);
            break;
        }
    }
    assert_eq!(
        query_alert
            .expect("CVE-2024-33939 query IDOR must trigger")
            .reason,
        BolaReason::SequentialTraversal
    );

    // 3. Blind UUID 403/404 probing on `/v1/users/{id}/cards`:
    let cards_op = spec
        .find_operation(
            "GET",
            "/v1/users/3f2504e0-4f89-11d3-9a0c-0305e82c3301/cards",
        )
        .unwrap();
    let prober = ActorIdentity::resolve(Some("prober-1"), None, &[], attacker_ip, None);
    let mut probe_alert = None;
    for i in 0u64..15 {
        let p = format!("/v1/users/3f2504e0-4f89-11d3-9a0c-{i:012x}/cards");
        let access = extract_object_access("GET", &p, "", &[], Some(&cards_op), None, &[]).unwrap();
        if let Some(a) = bola.observe(&prober, &access, 403, None, now) {
            probe_alert = Some(a);
            break;
        }
    }
    assert_eq!(
        probe_alert.expect("UUID 403 probing must trigger").reason,
        BolaReason::AuthzProbing
    );

    // 4. Adaptive per-endpoint baseline (Cloudflare model):
    //    - `/v1/users/{id}/cards` normal baseline = 1 ID/window -> 6 IDs fires BaselineOutlier!
    for _ in 0..25 {
        bola.record_baseline_sample("GET", "/v1/users/{id}/cards", 1);
    }
    let stealth = ActorIdentity::resolve(Some("stealth-1"), None, &[], attacker_ip, None);
    let mut outlier_alert = None;
    for i in 0u64..8 {
        let p = format!("/v1/users/11111111-2222-3333-4444-{i:012x}/cards");
        let access = extract_object_access("GET", &p, "", &[], Some(&cards_op), None, &[]).unwrap();
        if let Some(a) = bola.observe(&stealth, &access, 200, None, now) {
            outlier_alert = Some(a);
            break;
        }
    }
    assert_eq!(
        outlier_alert
            .expect("adaptive baseline must catch 6-ID outlier on P99=1 endpoint")
            .reason,
        BolaReason::BaselineOutlier
    );

    //    - `/v1/products/{id}` normal baseline = 50 IDs/window -> browsing 40 random products produces 0 FP!
    let prod_op = spec.find_operation("GET", "/v1/products/sku-abc").unwrap();
    for _ in 0..25 {
        bola.record_baseline_sample("GET", "/v1/products/{id}", 50);
    }
    let shopper = ActorIdentity::resolve(Some("shopper-1"), None, &[], attacker_ip, None);
    for i in 0u64..40 {
        let p = format!("/v1/products/sku-{:08x}", i.wrapping_mul(2654435761));
        let access = extract_object_access("GET", &p, "", &[], Some(&prod_op), None, &[]).unwrap();
        assert!(
            bola.observe(&shopper, &access, 200, None, now).is_none(),
            "high-cardinality catalog browsing must not FP when baseline mean=50"
        );
    }

    // 5. Allowlisted batch service account (`svc-etl`) & internal CIDR (`10.0.0.0/8`) -> 0 FP!
    let etl = ActorIdentity::resolve(Some("svc-etl"), None, &[], attacker_ip, None);
    let internal_ip: IpAddr = "10.2.3.4".parse().unwrap();
    let internal_actor = ActorIdentity::resolve(None, None, &[], internal_ip, None);
    for sid in 1u64..=40 {
        let p = format!("/api/chat/get-chat-session/{sid}");
        let access = extract_object_access("GET", &p, "", &[], Some(&chat_op), None, &[]).unwrap();
        assert!(bola.observe(&etl, &access, 200, None, now).is_none());
        assert!(
            bola.observe(&internal_actor, &access, 200, None, now)
                .is_none()
        );
    }
}

#[test]
fn object_provenance_bloom_and_sequence_integrity() {
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: checkout, version: "1"}
paths:
  /v1/cart:
    post: {}
  /v1/checkout:
    post:
      x-wafi-requires: ["POST /v1/cart"]
  /v1/orders:
    get: {}
  /v1/orders/{orderId}:
    get:
      parameters:
        - {name: orderId, in: path, required: true, schema: {type: string}}
"##,
    );
    let cfg = ApiConfig {
        bola: Some(BolaConfig {
            provenance: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let site_api = SiteApi::with_spec(cfg, Some(spec)).unwrap();
    let spec = site_api.current_spec().unwrap();
    let bola = site_api.bola.as_ref().unwrap();
    let now = 1_700_000_000u64;
    let ip: IpAddr = "198.51.100.20".parse().unwrap();
    let actor = ActorIdentity::resolve(Some("buyer-1"), None, &[], ip, None);

    // 1. Sequence Integrity: direct POST /v1/checkout without prior POST /v1/cart fails!
    let cart_op = spec.find_operation("POST", "/v1/cart").unwrap();
    let checkout_op = spec.find_operation("POST", "/v1/checkout").unwrap();
    assert!(!bola.check_sequence(&actor, &checkout_op.requires_ops, now));
    bola.record_visit(&actor, cart_op.id, now);
    assert!(bola.check_sequence(&actor, &checkout_op.requires_ops, now));

    // 2. Object Provenance Bloom: response from `GET /v1/orders` issues orderId 1042 & 1088.
    let order_op = spec.find_operation("GET", "/v1/orders/1042").unwrap();
    bola.record_issued_from_json(
        &actor,
        &order_op.response_id_fields,
        br#"{"items":[{"orderId":"1042"},{"orderId":"1088"}]}"#,
        now,
    );
    // Requesting issued order `1042` -> clean!
    let own_access = extract_object_access(
        "GET",
        "/v1/orders/1042",
        "",
        &[],
        Some(&order_op),
        Some("buyer-1"),
        &[],
    )
    .unwrap();
    assert!(bola.observe(&actor, &own_access, 200, None, now).is_none());

    // 1-shot BOLA: requesting unissued order `9999` -> immediate `UnissuedObjectAccess` High!
    let stolen_access = extract_object_access(
        "GET",
        "/v1/orders/9999",
        "",
        &[],
        Some(&order_op),
        Some("buyer-1"),
        &[],
    )
    .unwrap();
    let alert = bola
        .observe(&actor, &stolen_access, 200, None, now)
        .expect("unissued order 9999 must trigger provenance BOLA on first shot");
    assert_eq!(alert.reason, BolaReason::UnissuedObjectAccess);
}

#[test]
fn four_state_reconciliation_auth_posture_and_isomorphic_learner() {
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: gov, version: "2"}
paths:
  /api/v1/orders/{id}:
    get:
      responses: {"200": {description: ok}}
  /api/v2/orders/{id}:
    get:
      parameters: [{name: page, in: query, schema: {type: integer}}]
      responses: {"200": {description: ok}}
  /api/v2/legacy-report:
    get:
      deprecated: true
      responses: {"200": {description: ok}}
  /api/v2/unused-endpoint:
    post:
      responses: {"201": {description: created}}
"##,
    );
    let t0 = 1_700_000_000u64;
    let inv = Inventory::new_at(t0);
    let ip1: IpAddr = "198.51.100.1".parse().unwrap();
    let ip2: IpAddr = "198.51.100.2".parse().unwrap();

    // Active v2 endpoint WITH undeclared query param (`role=administrator`, CVE-2020-10257 drift)
    // and undeclared 500 status!
    inv.record_detailed(
        100,
        "GET",
        "/api/v2/orders/10",
        "page=1&role=administrator",
        None,
        &[],
        Some(ip1),
        true,
        200,
        t0 + 10,
    );
    inv.record_detailed(
        100,
        "GET",
        "/api/v2/orders/11",
        "page=2",
        None,
        &[],
        Some(ip1),
        true,
        500,
        t0 + 11,
    );
    // Legacy v1 endpoint still receiving calls alongside active v2 -> Zombie!
    inv.record_detailed(
        100,
        "GET",
        "/api/v1/orders/5",
        "",
        None,
        &[],
        Some(ip1),
        true,
        200,
        t0 + 12,
    );
    // Real Shadow Exposure CVEs (CVE-2020-10532 `/rest/domains/list`, CVE-2020-14179 Jira)
    inv.record_detailed(
        100,
        "GET",
        "/rest/domains/list",
        "sortCol=name",
        None,
        &[],
        Some(ip1),
        false,
        200,
        t0 + 15,
    );
    inv.record_detailed(
        100,
        "GET",
        "/rest/domains/list",
        "sortCol=name",
        None,
        &[],
        Some(ip2),
        false,
        200,
        t0 + 16,
    );
    // 404 scanner noise MUST NOT pollute shadow inventory!
    inv.record_detailed(
        100,
        "GET",
        "/random-404-scan",
        "",
        None,
        &[],
        Some(ip1),
        false,
        404,
        t0 + 17,
    );

    // 31 days later: `/api/v2/unused-endpoint` becomes an inactive Zombie too.
    let cfg = ApiConfig {
        zombie_after_secs: 30 * 86_400,
        shadow_min_calls: 2,
        shadow_min_sources: 2,
        ..Default::default()
    };
    let rec = inv.reconcile_at(Some(&spec), &cfg, t0 + 100);
    let find_ep = |p: &str| {
        rec["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["path"] == p)
            .cloned()
    };

    let v2 = find_ep("/api/v2/orders/{id}").unwrap();
    assert_eq!(v2["lifecycle"], "drifted");
    assert_eq!(v2["drift"]["undeclared_query_params"], json!(["role"]));
    assert_eq!(v2["drift"]["undeclared_statuses"], json!([500]));

    let v1 = find_ep("/api/v1/orders/{id}").unwrap();
    assert_eq!(v1["lifecycle"], "zombie");
    assert_eq!(v1["zombie_reason"], "legacy_version_coexistence");

    let shadow = find_ep("/rest/domains/list").unwrap();
    assert_eq!(shadow["lifecycle"], "shadow");
    assert_eq!(shadow["risk"], "high");

    assert!(find_ep("/random-404-scan").is_none());

    // OpenAPI patch exports ONLY the shadow route + drifted additions!
    let patch = inv.openapi_patch("gov", Some(&spec), &cfg, t0 + 100);
    assert!(patch["paths"]["/rest/domains/list"]["get"].is_object());
    assert!(patch["paths"]["/api/v2/orders/{id}"]["get"]["parameters"].is_array());
    assert!(patch["paths"]["/api/v1/orders/{id}"].is_null());

    // Regex for one-click virtual patch blocking matches concrete IDs only.
    let re = regex::Regex::new(&template_to_path_regex("/rest/domains/{id}")).unwrap();
    assert!(re.is_match("/rest/domains/42"));
    assert!(!re.is_match("/rest/domains/42/extra"));

    // Zero-spec Authentication Posture Regression: 25 authenticated calls, then
    // 1 unauthenticated 200 -> immediate `AuthPostureRegression`!
    let auth_inv = Inventory::new_at(t0);
    for i in 0..25u64 {
        assert!(
            auth_inv
                .record_detailed(
                    100,
                    "GET",
                    "/api/internal/export",
                    &format!("uid={i}"),
                    None,
                    &[],
                    Some(ip1),
                    true,
                    200,
                    t0 + i
                )
                .is_none()
        );
    }
    let reg = auth_inv
        .record_detailed(
            100,
            "GET",
            "/api/internal/export",
            "uid=99",
            None,
            &[],
            Some(ip2),
            false,
            200,
            t0 + 30,
        )
        .expect("unauthenticated 200 on 100%-auth endpoint must fire AuthPostureRegression");
    assert_eq!(reg.kind, DeviationKind::AuthPostureRegression);

    // Isomorphic ContractLearner: learned OpenAPI draft infers `integer` + `x-wafi-object-id: true`
    // for high-cardinality `uid` and compiles straight back into a working `Spec`!
    let learned = auth_inv.openapi("learned");
    let compiled = Spec::compile(&learned).unwrap();
    let learned_op = compiled
        .find_operation("GET", "/api/internal/export")
        .unwrap();
    assert!(
        learned_op.object_slots.iter().any(|s| s.name == "uid"),
        "ContractLearner must infer high-cardinality `uid` as ObjectSlot without hardcoded name lists"
    );
}

#[test]
fn runtime_custom_endpoints_inline_upsert_delete_and_hot_swap() {
    // Inline `[[sites.<name>.api.endpoints]]` + runtime upsert/delete/replace_contract.
    let mut cfg = ApiConfig {
        mode: Mode::Block,
        ..Default::default()
    };
    cfg.endpoints.push(CustomEndpointSpec {
        method: "GET".to_string(),
        path: "/v1/custom/{item_id}".to_string(),
        auth_required: Some(true),
        scopes: vec!["items:read".to_string()],
        parameters: vec![CustomParamSpec {
            name: "item_id".to_string(),
            r#in: "path".to_string(),
            required: true,
            r#type: Some("integer".to_string()),
            ..Default::default()
        }],
        ..Default::default()
    });
    let site_api = SiteApi::new(cfg).unwrap();
    let spec1 = site_api.current_spec().unwrap();
    assert!(spec1.find_operation("GET", "/v1/custom/42").is_some());
    assert!(spec1.find_operation("POST", "/v1/promoted").is_none());

    // Runtime upsert: promote a custom/shadow endpoint live with zero restart.
    let n = site_api
        .upsert_endpoint(&CustomEndpointSpec {
            method: "POST".to_string(),
            path: "/v1/promoted".to_string(),
            auth_required: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(n, 2);
    assert!(
        site_api
            .current_spec()
            .unwrap()
            .find_operation("POST", "/v1/promoted")
            .is_some()
    );

    // Runtime delete: retire `/v1/custom/{item_id}` live.
    assert!(
        site_api
            .remove_endpoint("GET", "/v1/custom/{item_id}")
            .unwrap()
    );
    assert!(
        site_api
            .current_spec()
            .unwrap()
            .find_operation("GET", "/v1/custom/42")
            .is_none()
    );

    // Full hot-swap via `replace_contract`.
    let new_doc = json!({
        "openapi": "3.0.3",
        "info": {"title": "v2", "version": "2"},
        "paths": {"/v2/health": {"get": {"responses": {"200": {"description": "ok"}}}}}
    });
    assert_eq!(site_api.replace_contract(new_doc).unwrap(), 1);
    assert!(
        site_api
            .current_spec()
            .unwrap()
            .find_operation("GET", "/v2/health")
            .is_some()
    );

    // Per-deviation policy override check.
    let mut pcfg = ApiConfig {
        mode: Mode::Block,
        ..Default::default()
    };
    pcfg.policy.insert(DeviationKind::SchemaDrift, Mode::Detect);
    pcfg.policy
        .insert(DeviationKind::DeprecatedOrZombie, Mode::Block);
    assert_eq!(pcfg.action_for(DeviationKind::SchemaDrift), Mode::Detect);
    assert_eq!(
        pcfg.action_for(DeviationKind::DeprecatedOrZombie),
        Mode::Block
    );
    assert_eq!(
        pcfg.action_for(DeviationKind::ClaimBindingMismatch),
        Mode::Block
    );
}

#[test]
fn bounded_memory_mini_hll_and_provenance_bloom_invariants() {
    // 1. MiniHll accuracy & merge.
    let mut h1 = MiniHll::default();
    let mut h2 = MiniHll::default();
    for i in 0u64..15 {
        h1.insert_bytes(format!("id-{i}").as_bytes());
    }
    // The hash is keyed per process, so 15 ids collide in the 64 registers
    // by chance: 12..=18 failed in 0.6% of runs (simulated, and seen in a
    // gate). 9..=21 fails only with 7 or more collisions (none in 200,000
    // simulated runs); 15 ids can never estimate above 17.
    assert!(
        (9..=21).contains(&h1.estimate()),
        "small-range LinearCounting estimate: {}",
        h1.estimate()
    );
    for i in 10u64..500 {
        h2.insert_bytes(format!("id-{i}").as_bytes());
    }
    h1.merge(&h2);
    let est = h1.estimate();
    // 64 registers estimate 500 ids within about 13% (one standard error), so
    // 350..=680 failed in 0.8% of runs (simulated, and seen in a gate).
    // 250..=1000 failed in none of 50,000 simulated runs (326 to 849).
    assert!(
        (250..=1000).contains(&est),
        "merged 500-item MiniHll estimate out of bounds: {est}"
    );

    // 2. ProvenanceBloom zero false negatives.
    let mut bloom = ProvenanceBloom::default();
    for i in 0u64..80 {
        bloom.insert_object("orderId", format!("ord-{i}").as_bytes());
    }
    for i in 0u64..80 {
        assert!(bloom.contains_object("orderId", format!("ord-{i}").as_bytes()));
    }

    // 3. Strictly bounded BolaTracker under 5,000-actor flood with max_entries = 64.
    let site_api = SiteApi::with_spec(
        ApiConfig {
            bola: Some(BolaConfig {
                max_entries: 64,
                max_sessions: 32,
                provenance: true,
                ..Default::default()
            }),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let bola = site_api.bola.as_ref().unwrap();
    let now = 1_700_000_000u64;
    for a in 0u64..5000 {
        let ip: IpAddr = format!("198.51.{}.{}", (a / 250) % 255, a % 250)
            .parse()
            .unwrap();
        let actor = ActorIdentity::resolve(Some(&format!("u-{a}")), None, &[], ip, None);
        let access = extract_object_access("GET", "/items/123", "", &[], None, None, &[]).unwrap();
        bola.observe(&actor, &access, 200, None, now);
        bola.record_visit(&actor, 1, now);
    }
    assert!(bola.len() <= 64, "entries exceeded cap: {}", bola.len());
    bola.sweep(now + 10_000);
    assert!(bola.is_empty());
}

#[test]
fn drift_keeps_operation_match_and_hpp_cookie_oneof_and_base_path_checks_hold() {
    // Regression #1 (P0): Detect-mode `?extra=1` MUST NOT short-circuit `evaluate_request`
    // and lose `MatchedOperation` (which would skip Body `readOnly` BOPLA & BOLA).
    // Regression #5 (P1): Case-insensitive HPP (`?user_id=1&USER_ID=2`), `path` vs `Cookie`
    // conflict, case-insensitive body-vs-path conflict, and `application/merge-patch+json`.
    // Regression #9 (P2): OpenAPI 3.1 `oneOf` / `anyOf` `readOnly` & `writeOnly` extraction.
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: hardened, version: "1"}
servers: [{url: "https://api.example.com/v1"}]
paths:
  /users/{userId}:
    patch:
      parameters:
        - {name: userId, in: path, required: true, schema: {type: integer}}
        - {name: filter, in: query, schema: {type: string}}
      requestBody:
        required: true
        content:
          application/merge-patch+json:
            schema:
              oneOf:
                - type: object
                  properties:
                    userId: {type: integer}
                    display_name: {type: string}
                    role: {type: string, readOnly: true}
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                anyOf:
                  - type: object
                    properties:
                      api_secret: {type: string, writeOnly: true}
"##,
    );
    let claims = BTreeMap::new();

    // 1. Even with undeclared `?extra=1`, `evaluate_request` STILL returns `matched: Some(...)`
    //    so downstream body `readOnly` check still blocks Mass Assignment!
    let outcome = spec.evaluate_request(&ContractRequest {
        method: "PATCH",
        path: "/v1/users/42",
        query: "extra=1",
        headers: &[],
        principal_id: None,
        principal_scopes: &[],
        principal_auth: None,
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        outcome
            .deviations
            .iter()
            .any(|d| d.kind == DeviationKind::SchemaDrift)
    );
    let matched = outcome
        .matched
        .expect("evaluate_request must preserve MatchedOperation on non-routing deviations");

    // 2. `oneOf` + `application/merge-patch+json` catches `readOnly: true` Mass Assignment!
    let ma = matched
        .operation
        .check_body_contract(
            Some("application/merge-patch+json"),
            br#"{"display_name":"x","role":"admin"}"#,
            &matched.path_values,
            &matched.query_values,
        )
        .unwrap_err();
    assert_eq!(ma.kind, DeviationKind::ReadOnlyMassAssignment);

    // 3. Case-insensitive body-vs-path conflict (`USERID: 99` vs path `userId=42`):
    let bconf = matched
        .operation
        .check_body_contract(
            Some("application/merge-patch+json"),
            br#"{"USERID":99}"#,
            &matched.path_values,
            &matched.query_values,
        )
        .unwrap_err();
    assert_eq!(bconf.kind, DeviationKind::ParamLocationConflict);

    // 4. `anyOf` response `writeOnly: true` caught:
    let rdevs = matched.operation.check_response_contract(
        200,
        Some("application/json"),
        Some(br#"{"api_secret":"shh"}"#),
    );
    assert!(
        rdevs
            .iter()
            .any(|d| d.kind == DeviationKind::WriteOnlyDataExposure)
    );

    // 5. Case-insensitive duplicate query HPP (`?filter=a&FILTER=b`):
    let hpp = spec.evaluate_request(&ContractRequest {
        method: "PATCH",
        path: "/v1/users/42",
        query: "filter=a&FILTER=b",
        headers: &[],
        principal_id: None,
        principal_scopes: &[],
        principal_auth: None,
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        hpp.deviations
            .iter()
            .any(|d| d.kind == DeviationKind::ParamLocationConflict)
    );

    // 6. Path vs Cookie BOLA pollution (`Cookie: userId=99` on `/v1/users/42`):
    let cookie_hdrs = vec![("cookie".to_string(), "userId=99".to_string())];
    let cconf = spec.evaluate_request(&ContractRequest {
        method: "PATCH",
        path: "/v1/users/42",
        query: "",
        headers: &cookie_hdrs,
        principal_id: None,
        principal_scopes: &[],
        principal_auth: None,
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        cconf
            .deviations
            .iter()
            .any(|d| d.kind == DeviationKind::ParamLocationConflict)
    );

    // 7. Regression #8 (P1): small pagination `page=1..10` is NOT inferred as ObjectSlot,
    //    while 25 distinct object IDs (`uid=100..125`) ARE inferred as ObjectSlot!
    let inv = Inventory::new_at(1_700_000_000);
    for i in 1..=10u64 {
        inv.record_detailed(
            100,
            "GET",
            "/v1/feed",
            &format!("page={i}"),
            None,
            &[],
            None,
            false,
            200,
            1_700_000_000 + i,
        );
    }
    for i in 100..125u64 {
        inv.record_detailed(
            100,
            "GET",
            "/v1/feed",
            &format!("uid={i}"),
            None,
            &[],
            None,
            false,
            200,
            1_700_000_100 + i,
        );
    }
    let learned_spec = Spec::compile(&inv.openapi("feed")).unwrap();
    let feed_op = learned_spec.find_operation("GET", "/v1/feed").unwrap();
    assert!(!feed_op.object_slots.iter().any(|s| s.name == "page"));
    assert!(feed_op.object_slots.iter().any(|s| s.name == "uid"));

    // 8. Regression #7 (P1): `remove_endpoint` strips `servers[0].url` base `/v1`
    //    AND runtime contract edits persist atomically across `SiteApi` restarts!
    let dir = wafi_common::scratch::Scratch::dir("wafi-api-persist");
    std::fs::create_dir_all(&dir).unwrap();
    let persist_file = dir.join("site.json");
    let spec_file = dir.join("base.yaml");
    std::fs::write(
        &spec_file,
        r##"
openapi: 3.0.3
info: {title: p, version: "1"}
servers: [{url: "https://api.example.com/v1"}]
paths:
  /orders/{id}:
    get: {}
"##,
    )
    .unwrap();
    let cfg = ApiConfig {
        openapi: Some(spec_file),
        ..Default::default()
    };
    let sa1 = SiteApi::with_persist_path(cfg.clone(), Some(persist_file.clone())).unwrap();
    sa1.upsert_endpoint(&CustomEndpointSpec {
        method: "POST".to_string(),
        path: "/v1/custom".to_string(),
        ..Default::default()
    })
    .unwrap();
    // Delete using the full server-prefixed path `/v1/orders/{id}`!
    assert!(sa1.remove_endpoint("GET", "/v1/orders/{id}").unwrap());
    assert!(
        sa1.current_spec()
            .unwrap()
            .find_operation("GET", "/v1/orders/1")
            .is_none()
    );
    assert!(
        sa1.current_spec()
            .unwrap()
            .find_operation("POST", "/v1/custom")
            .is_some()
    );

    // Simulate gateway restart: new `SiteApi` loads persisted contract automatically!
    let sa2 = SiteApi::with_persist_path(cfg, Some(persist_file)).unwrap();
    let sp2 = sa2.current_spec().unwrap();
    assert!(sp2.find_operation("GET", "/v1/orders/1").is_none());
    assert!(sp2.find_operation("POST", "/v1/custom").is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn typed_scalar_params_reject_sqli_and_array_styles_validate() {
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: params141, version: "1"}
paths:
  /users:
    get:
      parameters:
        - name: id
          in: query
          schema: {type: integer, minimum: 1}
        - name: tag
          in: query
          style: form
          explode: true
          schema:
            type: array
            minItems: 1
            maxItems: 3
            items: {type: string, enum: [vip, beta, staff]}
        - name: ids
          in: query
          style: form
          explode: false
          schema:
            type: array
            items: {type: integer, minimum: 1}
        - name: pipe_tags
          in: query
          style: pipeDelimited
          explode: false
          schema:
            type: array
            items: {type: string, minLength: 2}
        - name: filter_obj
          in: query
          schema: {type: object}
        - name: json_q
          in: query
          content:
            application/json:
              schema: {type: object}
  /users/{id}:
    get:
      parameters:
        - name: id
          in: path
          required: true
          schema: {type: integer, minimum: 1}
"##,
    );

    // Exact #141 acceptance examples: SQLi in typed integer query & path params rejected 400!
    assert_eq!(
        spec.check("GET", "/users", "id=1%20or%201%3D1")
            .unwrap_err()
            .status,
        400
    );
    assert_eq!(
        spec.check("GET", "/users/1'--", "").unwrap_err().status,
        400
    );

    // Valid scalar + exploded repeated array (`?tag=vip&tag=beta`) MUST pass and NOT
    // trigger false-positive HPP `ParamLocationConflict`!
    assert!(
        spec.check(
            "GET",
            "/users",
            "id=42&tag=vip&tag=beta&ids=1,2,3&pipe_tags=ab|cd"
        )
        .is_ok()
    );

    // Optional params omitted -> OK.
    assert!(spec.check("GET", "/users", "").is_ok());

    // Array constraint violations rejected: invalid item enum, > maxItems, bad integer item!
    assert_eq!(
        spec.check("GET", "/users", "tag=vip&tag=invalid")
            .unwrap_err()
            .status,
        400
    );
    assert_eq!(
        spec.check("GET", "/users", "tag=vip&tag=beta&tag=staff&tag=vip")
            .unwrap_err()
            .status,
        400
    );
    assert_eq!(
        spec.check("GET", "/users", "ids=1,notint")
            .unwrap_err()
            .status,
        400
    );
    assert_eq!(
        spec.check("GET", "/users", "pipe_tags=a|bc")
            .unwrap_err()
            .status,
        400
    );

    // Scalar duplicate query param STILL flagged as HPP ParamLocationConflict!
    let claims = BTreeMap::new();
    let dup = spec.evaluate_request(&ContractRequest {
        method: "GET",
        path: "/users",
        query: "id=1&id=2",
        headers: &[],
        principal_id: None,
        principal_scopes: &[],
        principal_auth: None,
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        dup.deviations
            .iter()
            .any(|d| d.kind == DeviationKind::ParamLocationConflict)
    );

    // Unsupported object/content params load with warning without crashing and accept string values.
    assert!(
        spec.check("GET", "/users", "filter_obj=x&json_q=%7B%7D")
            .is_ok()
    );
}

#[test]
fn sensitive_data_field_paths_redact_sampling_inventory_and_excessive_baseline() {
    use wafi_core::api::{SensitiveDataConfig, SensitiveDataMode, SensitiveDataScanner};

    // 1. Nested JSON scanning + exact normalized JSONPath (`$.data[*].id_card`) + redaction!
    let scanner = SensitiveDataScanner::compile(SensitiveDataConfig {
        sample: 1.0,
        max_bytes: 262_144,
        detectors: vec!["default".into()],
        mode: SensitiveDataMode::Redact,
        ..Default::default()
    })
    .unwrap();
    let payload = br#"{
        "data": [
            {"name": "Alice", "id_card": "11010519491231002X", "email": "alice@example.com"},
            {"name": "Bob", "id_card": "11010519491231002X", "aws": "AKIAIOSFODNN7EXAMPLE"}
        ],
        "meta": {"card": "4111 1111 1111 1111"}
    }"#;
    let res = scanner.scan_json_bytes(payload).expect("valid JSON");
    assert_eq!(res.max_array_len, 2);
    let pairs: Vec<(&str, &str)> = res
        .hits
        .iter()
        .map(|h| (h.path.as_str(), h.kind.as_str()))
        .collect();
    assert!(
        pairs.contains(&("$.data[*].id_card", "cn_resident_id")),
        "{pairs:?}"
    );
    assert!(pairs.contains(&("$.data[*].email", "email")), "{pairs:?}");
    assert!(
        pairs.contains(&("$.data[*].aws", "aws_access_key")),
        "{pairs:?}"
    );
    assert!(pairs.contains(&("$.meta.card", "credit_card")), "{pairs:?}");

    // Redacted body must remain valid JSON with zero raw PII/secrets!
    let redacted = res.redacted_body.expect("redact action produces JSON");
    let redacted_str = std::str::from_utf8(&redacted).unwrap();
    assert!(!redacted_str.contains("11010519491231002X"));
    assert!(!redacted_str.contains("alice@example.com"));
    assert!(!redacted_str.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!redacted_str.contains("4111 1111 1111 1111"));
    assert!(redacted_str.contains("[REDACTED:cn_resident_id]"));
    let parsed: wafi_common::json::Value = wafi_common::json::from_slice(&redacted).unwrap();
    assert_eq!(parsed["data"][0]["name"], "Alice");

    // 2. Default detectors exclude OAuth login JWTs (zero false positives on `/oauth/token`).
    let jwt_resp =
        br#"{"access_token":"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlX2hlcmU"}"#;
    assert!(scanner.scan_json_bytes(jwt_resp).unwrap().hits.is_empty());

    // 3. Size cap (`max_bytes`) and sampling (`sample = 0.0` never samples; `0.5` samples ~half).
    let tiny = SensitiveDataScanner::compile(SensitiveDataConfig {
        max_bytes: 64,
        ..Default::default()
    })
    .unwrap();
    assert!(tiny.scan_json_bytes(&[b' '; 128]).is_none());

    let zero_sample = SensitiveDataScanner::compile(SensitiveDataConfig {
        sample: 0.0,
        ..Default::default()
    })
    .unwrap();
    assert!((0..20).all(|_| !zero_sample.should_sample()));

    let half_sample = SensitiveDataScanner::compile(SensitiveDataConfig {
        sample: 0.5,
        ..Default::default()
    })
    .unwrap();
    let sampled = (0..1000).filter(|_| half_sample.should_sample()).count();
    assert!(
        (350..=650).contains(&sampled),
        "half sample count: {sampled}"
    );

    // 4. Inventory & OpenAPI export merge (`x-wafi-sensitive-data`).
    let inv = Inventory::default();
    inv.record(100, "GET", "/v1/customers", "", None, 200);
    inv.record_sensitive_fields(100, "GET", "/v1/customers", &res.hits);
    let list = inv.list();
    assert_eq!(list["summary"]["sensitive_endpoints"], 1);
    let sdata = list["endpoints"][0]["sensitive_data"].as_array().unwrap();
    assert!(
        sdata
            .iter()
            .any(|e| e["path"] == "$.data[*].id_card" && e["kind"] == "cn_resident_id"),
        "{sdata:?}"
    );
    let doc = inv.openapi("crm");
    assert!(doc["paths"]["/v1/customers"]["get"]["x-wafi-sensitive-data"].is_array());

    // 5. Excessive Data Exposure EWMA baseline (`api:excessive_data`):
    //    15 normal responses returning ~10 rows -> 500-row spike triggers alert!
    for i in 0..16usize {
        assert!(
            scanner
                .observe_record_count("GET", "/v1/customers", "user-1", 8 + (i % 5))
                .is_none()
        );
    }
    let alert = scanner
        .observe_record_count("GET", "/v1/customers", "scraper-1", 500)
        .expect("500-row dump must exceed ~10-row EWMA baseline");
    assert_eq!(alert.signal, "api:excessive_data");
    assert_eq!(alert.records, 500);
}

#[test]
fn contract_decoding_body_auth_duplicates_and_bola_hardening() {
    use wafi_core::api::{
        ActorIdentity, BolaConfig, BolaTracker, DeviationKind, collect_cookie_header,
        extract_object_access,
    };
    use wafi_core::ext::VerifiedAuthMethod;

    // Alerts 1, 2, 4, 6: OpenAPI contract with path/query/header/cookie params,
    // `x-wafi-bind`, `readOnly`, and multi-branch `security` (`oauth2` OR `apiKey`).
    let yaml = r#"
openapi: 3.0.3
info: { title: HardeningTest, version: "1.0" }
components:
  securitySchemes:
    oauth2:
      type: oauth2
    apiKey:
      type: apiKey
      in: header
      name: X-Api-Key
paths:
  /accounts/{acct_id}:
    post:
      security:
        - oauth2: ["admin:write"]
        - apiKey: []
      parameters:
        - name: acct_id
          in: path
          required: true
          x-wafi-bind: "claim:sub"
          schema: { type: string }
        - name: owner
          in: query
          x-wafi-bind: "claim:sub"
          schema: { type: string }
        - name: X-Tenant
          in: header
          x-wafi-bind: "claim:tenant"
          schema: { type: string }
        - name: tenant_ck
          in: cookie
          x-wafi-bind: "claim:tenant"
          schema: { type: string }
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                acct_id: { type: string }
                role: { type: string, readOnly: true }
      responses:
        "200": { description: ok }
  /oauth-only/{id}:
    get:
      security:
        - oauth2: ["read"]
      parameters:
        - name: id
          in: path
          required: true
          schema: { type: string }
      responses:
        "200": { description: ok }
"#;
    let spec = compile_yaml(yaml);
    let mut claims = BTreeMap::new();
    claims.insert("sub".into(), "u-101".into());
    claims.insert("tenant".into(), "t-1".into());

    // Alert 1: path value containing `&` is NOT truncated by form parser; must fail claim binding!
    let amp_path = spec.evaluate_request(&ContractRequest {
        method: "POST",
        path: "/accounts/u-101&evil=1",
        query: "",
        headers: &[],
        principal_id: Some("u-101"),
        principal_scopes: &["admin:write".into()],
        principal_auth: Some(VerifiedAuthMethod::OAuth2Bearer),
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        amp_path
            .deviations
            .iter()
            .any(|d| d.kind == DeviationKind::ClaimBindingMismatch),
        "path with '&' must not truncate to 'u-101': {:?}",
        amp_path.deviations
    );

    // Alert 1: percent-encoded `%26` in query value decodes to literal `&` without truncation.
    let amp_query = spec.evaluate_request(&ContractRequest {
        method: "POST",
        path: "/accounts/u-101",
        query: "owner=u-101%26other=2",
        headers: &[],
        principal_id: Some("u-101"),
        principal_scopes: &["admin:write".into()],
        principal_auth: Some(VerifiedAuthMethod::OAuth2Bearer),
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        amp_query
            .deviations
            .iter()
            .any(|d| d.kind == DeviationKind::ClaimBindingMismatch),
        "query with '%26' must not truncate to 'u-101': {:?}",
        amp_query.deviations
    );

    // Alert 4: duplicate scalar header & cookie values trigger ParamLocationConflict AND fail claim binding on 2nd value!
    let dup_headers = vec![
        ("x-tenant".into(), "t-1".into()),
        ("x-tenant".into(), "t-2".into()),
        ("cookie".into(), "tenant_ck=t-1".into()),
        ("cookie".into(), "tenant_ck=t-2".into()),
    ];
    let dup_res = spec.evaluate_request(&ContractRequest {
        method: "POST",
        path: "/accounts/u-101",
        query: "owner=u-101&owner=u-999",
        headers: &dup_headers,
        principal_id: Some("u-101"),
        principal_scopes: &["admin:write".into()],
        principal_auth: Some(VerifiedAuthMethod::OAuth2Bearer),
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        dup_res
            .deviations
            .iter()
            .any(|d| d.kind == DeviationKind::ParamLocationConflict)
    );
    assert!(
        dup_res
            .deviations
            .iter()
            .any(|d| d.kind == DeviationKind::ClaimBindingMismatch)
    );

    // Alert 6: OAuth2 bearer lacking `admin:write` cannot piggyback on `{apiKey: []}` OR-branch!
    let bfla_res = spec.evaluate_request(&ContractRequest {
        method: "POST",
        path: "/accounts/u-101",
        query: "",
        headers: &[],
        principal_id: Some("u-101"),
        principal_scopes: &["read".into()],
        principal_auth: Some(VerifiedAuthMethod::OAuth2Bearer),
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        bfla_res
            .deviations
            .iter()
            .any(|d| d.kind == DeviationKind::BflaScopeViolation),
        "OAuth2 caller without admin:write must get 403 BflaScopeViolation: {:?}",
        bfla_res.deviations
    );
    // ApiKeyHeader caller on oauth-only endpoint gets 401 AuthViolation.
    let wrong_scheme = spec.evaluate_request(&ContractRequest {
        method: "GET",
        path: "/oauth-only/42",
        query: "",
        headers: &[],
        principal_id: Some("svc-key"),
        principal_scopes: &["read".into()],
        principal_auth: Some(VerifiedAuthMethod::ApiKeyHeader),
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        wrong_scheme
            .deviations
            .iter()
            .any(|d| d.kind == DeviationKind::AuthViolation),
        "ApiKeyHeader must not satisfy oauth2-only branch: {:?}",
        wrong_scheme.deviations
    );
    // ApiKeyHeader caller on `{oauth2, apiKey}` endpoint satisfies `{apiKey: []}` cleanly.
    let apikey_ok = spec.evaluate_request(&ContractRequest {
        method: "POST",
        path: "/accounts/u-101",
        query: "",
        headers: &[],
        principal_id: Some("u-101"),
        principal_scopes: &[],
        principal_auth: Some(VerifiedAuthMethod::ApiKeyHeader),
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        apikey_ok.deviations.is_empty(),
        "{:?}",
        apikey_ok.deviations
    );

    // Alert 2: `evaluate_body_contract` reports SchemaDrift + ParamLocationConflict + ReadOnlyMassAssignment together
    // even when Content-Type is `text/plain`!
    let matched = apikey_ok.matched.unwrap();
    let body_devs = matched.operation.evaluate_body_contract(
        Some("text/plain"),
        br#"{"acct_id":"u-999","role":"admin"}"#,
        &matched.path_values,
        &matched.query_values,
    );
    assert!(
        body_devs
            .iter()
            .any(|d| d.kind == DeviationKind::SchemaDrift)
    );
    assert!(
        body_devs
            .iter()
            .any(|d| d.kind == DeviationKind::ParamLocationConflict)
    );
    assert!(
        body_devs
            .iter()
            .any(|d| d.kind == DeviationKind::ReadOnlyMassAssignment)
    );

    // Alert 5 & 10: HTTP/2 multiple Cookie headers joined by `collect_cookie_header` + deterministic `cluster_hash`.
    let mut hmap = wafi_http_types::HeaderMap::new();
    hmap.append(wafi_http_types::header::COOKIE, "a=1".parse().unwrap());
    hmap.append(
        wafi_http_types::header::COOKIE,
        "session_id=tok-xyz".parse().unwrap(),
    );
    let joined = collect_cookie_header(&hmap).unwrap();
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    let actor1 = ActorIdentity::resolve(None, Some(&joined), &["session_id".into()], ip, None);
    let actor2 = ActorIdentity::resolve(
        None,
        Some("a=1; session_id=tok-xyz"),
        &["session_id".into()],
        ip,
        None,
    );
    assert_eq!(actor1.kind, "session");
    assert_eq!(actor1.cluster_hash, actor2.cluster_hash);

    // Alert 3: trailing-slash canonicalization + percent-decoded multi-query/multi-cookie BOLA extraction.
    let trailing = extract_object_access(
        "GET",
        "/accounts/u-101/",
        "owner=u-101&owner=%75%2d%39%39%39",
        &[],
        Some(&matched.operation),
        Some("u-101"),
        &[],
    )
    .expect("object access extracted");
    assert_eq!(trailing.resource, "/accounts/{acct_id}?owner={owner}");
    assert!(
        !trailing.matches_principal,
        "second query owner=u-999 must clear matches_principal"
    );

    // Alert 8: BOLA adaptive baseline NEVER raises effective limit above static `distinct_ids`.
    let bola = BolaTracker::compile(BolaConfig {
        distinct_ids: 5,
        adaptive_baseline: true,
        baseline_min_samples: 5,
        baseline_sigma: 10.0,
        window_secs: 60,
        ..Default::default()
    })
    .unwrap();
    let normal_actor = ActorIdentity::resolve(Some("normal-user"), None, &[], ip, None);
    // Train baseline with high values (should still be clamped to <= distinct_ids = 5).
    for step in 0..30u64 {
        let now = 1_000 + step * 70;
        for id in 0..4u64 {
            let acc = extract_object_access(
                "GET",
                &format!("/items/{id}"),
                "",
                &[],
                None,
                Some("normal-user"),
                &[],
            )
            .unwrap();
            let _ = bola.observe(&normal_actor, &acc, 200, None, now);
        }
    }
    // Every actor, not most: the IDs are counted exactly at this size. A
    // sketch alone counts two IDs in one of its 64 registers as one, which
    // its process-random keys decide, so this assertion failed by chance.
    for n in 0..200u32 {
        let name = format!("attacker-{n}");
        let attacker = ActorIdentity::resolve(Some(&name), None, &[], ip, None);
        let fired_at = (1..=7u64).find(|i| {
            let acc = extract_object_access(
                "GET",
                &format!("/items/{}", i * 100),
                "",
                &[],
                None,
                Some(&name),
                &[],
            )
            .unwrap();
            bola.observe(&attacker, &acc, 200, None, 10_000).is_some()
        });
        assert_eq!(fired_at, Some(5), "static distinct_ids=5, {name}");
    }
}

#[test]
fn multi_scheme_auth_duplicate_cookies_long_ids_and_json_key_conflicts() {
    use wafi_core::api::{ActorIdentity, BolaConfig, BolaTracker, DeviationKind};
    use wafi_core::ext::VerifiedAuthMethod;

    // Alert 1: OAuth2-to-HttpBearer isolation, mutualTLS/unknown fail-closed,
    // and strict multi-scheme AND-branch verification.
    let yaml = r#"
openapi: 3.1.0
info: { title: Round2Auth, version: "1.0" }
components:
  securitySchemes:
    oauth2:
      type: oauth2
    bearerAuth:
      type: http
      scheme: bearer
    apiKey:
      type: apiKey
      in: header
      name: X-Api-Key
    mtls:
      type: mutualTLS
paths:
  /admin/orders:
    post:
      security:
        - oauth2: ["admin:write"]
        - bearerAuth: []
      responses: { "200": { description: ok } }
  /bearer-only:
    get:
      security:
        - bearerAuth: []
      responses: { "200": { description: ok } }
  /mtls-only:
    get:
      security:
        - mtls: []
      responses: { "200": { description: ok } }
  /mtls-or-oauth:
    post:
      security:
        - oauth2: ["admin:write"]
        - mtls: []
      responses: { "200": { description: ok } }
  /mfa-and:
    post:
      security:
        - oauth2: ["orders:write"]
          apiKey: []
      responses: { "200": { description: ok } }
  /users/{id}:
    put:
      security: []
      parameters:
        - name: id
          in: path
          required: true
          schema: { type: integer }
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                id: { type: string }
                user:
                  type: object
                  properties:
                    role: { type: string, readOnly: true }
      responses: { "200": { description: ok } }
"#;
    let spec = compile_yaml(yaml);
    let empty_claims = BTreeMap::new();

    // 1a: Unprivileged OAuth2 caller cannot bypass `admin:write` via sibling `bearerAuth: []`.
    let r1 = spec.evaluate_request(&ContractRequest {
        method: "POST",
        path: "/admin/orders",
        query: "",
        headers: &[("authorization".into(), "Bearer jwt".into())],
        principal_id: Some("u-1"),
        principal_scopes: &["read".into()],
        principal_auth: Some(VerifiedAuthMethod::OAuth2Bearer),
        claims: &empty_claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        r1.deviations
            .iter()
            .any(|d| d.kind == DeviationKind::BflaScopeViolation),
        "OAuth2 without admin:write must not satisfy sibling bearerAuth: {:?}",
        r1.deviations
    );

    // 1b: OAuth2 caller cannot satisfy `bearerAuth`-only endpoint when spec defines `oauth2`.
    let r2 = spec.evaluate_request(&ContractRequest {
        method: "GET",
        path: "/bearer-only",
        query: "",
        headers: &[("authorization".into(), "Bearer jwt".into())],
        principal_id: Some("u-1"),
        principal_scopes: &[],
        principal_auth: Some(VerifiedAuthMethod::OAuth2Bearer),
        claims: &empty_claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        r2.deviations
            .iter()
            .any(|d| d.kind == DeviationKind::AuthViolation),
        "OAuth2 must not satisfy bearerAuth-only endpoint: {:?}",
        r2.deviations
    );

    // 1c: `mutualTLS` fails closed for non-mTLS callers and cannot bypass sibling scoped OAuth2.
    let r3 = spec.evaluate_request(&ContractRequest {
        method: "GET",
        path: "/mtls-only",
        query: "",
        headers: &[("x-api-key".into(), "k".into())],
        principal_id: Some("u-1"),
        principal_scopes: &[],
        principal_auth: Some(VerifiedAuthMethod::ApiKeyHeader),
        claims: &empty_claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        r3.deviations
            .iter()
            .any(|d| d.kind == DeviationKind::AuthViolation),
        "mutualTLS must fail closed for ApiKeyHeader: {:?}",
        r3.deviations
    );
    let r4 = spec.evaluate_request(&ContractRequest {
        method: "POST",
        path: "/mtls-or-oauth",
        query: "",
        headers: &[("authorization".into(), "Bearer jwt".into())],
        principal_id: Some("u-1"),
        principal_scopes: &["read".into()],
        principal_auth: Some(VerifiedAuthMethod::OAuth2Bearer),
        claims: &empty_claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        r4.deviations
            .iter()
            .any(|d| d.kind == DeviationKind::BflaScopeViolation),
        "mutualTLS sibling branch must not bypass OAuth2 scope: {:?}",
        r4.deviations
    );

    // 1d: AND-branch (`oauth2` AND `apiKey`) must reject bogus unverified `X-Api-Key: dummy`.
    let r5 = spec.evaluate_request(&ContractRequest {
        method: "POST",
        path: "/mfa-and",
        query: "",
        headers: &[
            ("authorization".into(), "Bearer jwt".into()),
            ("x-api-key".into(), "dummy".into()),
        ],
        principal_id: Some("u-1"),
        principal_scopes: &["orders:write".into()],
        principal_auth: Some(VerifiedAuthMethod::OAuth2Bearer),
        claims: &empty_claims,
        require_verified_principal: true,
        verified_client_cert: false,
    });
    assert!(
        r5.deviations
            .iter()
            .any(|d| d.kind == DeviationKind::AuthViolation),
        "bogus X-Api-Key header must not satisfy AND-branch: {:?}",
        r5.deviations
    );

    // Alert 2: Duplicate conflicting session cookies fall back to verified IP (stable hash)
    // and retain candidate hashes so active BOLA blocks cannot be evaded with a decoy cookie.
    let ip: IpAddr = "198.51.100.77".parse().unwrap();
    let names = vec!["session_id".to_string(), "PHPSESSID".to_string()];
    let real = ActorIdentity::resolve(None, Some("session_id=real-victim-sess"), &names, ip, None);
    let dup1 = ActorIdentity::resolve(
        None,
        Some("session_id=nonce-1; session_id=real-victim-sess"),
        &names,
        ip,
        None,
    );
    let dup2 = ActorIdentity::resolve(
        None,
        Some("session_id=nonce-2; session_id=real-victim-sess"),
        &names,
        ip,
        None,
    );
    let cross = ActorIdentity::resolve(
        None,
        Some("PHPSESSID=nonce-3; session_id=real-victim-sess"),
        &names,
        ip,
        None,
    );
    assert_eq!(
        dup1.hash, dup2.hash,
        "rotating decoy cookie must not mint new actor identity"
    );
    assert_eq!(dup1.hash, cross.hash);
    assert!(dup1.duplicate_session_cookie.is_some());
    assert!(dup1.alt_hashes.contains(&real.hash));

    // Block `real`, then verify `dup1` is STILL blocked via `alt_hashes`.
    let bola = BolaTracker::compile(BolaConfig {
        mode: Mode::Block,
        distinct_ids: 3,
        sequential_hits: 100,
        provenance: true,
        ..Default::default()
    })
    .unwrap();
    for id in 1..=5u64 {
        let acc = extract_object_access("GET", &format!("/orders/{id}"), "", &[], None, None, &[])
            .unwrap();
        let _ = bola.observe(&real, &acc, 200, None, 1_000);
    }
    let probe = extract_object_access("GET", "/orders/99", "", &[], None, None, &[]).unwrap();
    assert!(
        bola.check_blocked(&dup1, &probe, 1_001).is_some(),
        "prepending decoy session cookie must not evade active BOLA block"
    );

    // Alert 3: >128-byte leading-zero and '+'-signed numeric IDs still extracted,
    // canonicalized to "101", and matched identically in BOLA & ProvenanceBloom.
    let op = spec.find_operation("PUT", "/users/101").unwrap();
    let padded_id = format!("{}101", "0".repeat(130));
    let padded_path = format!("/users/{padded_id}");
    let padded_acc = extract_object_access("PUT", &padded_path, "", &[], Some(&op), None, &[])
        .expect(">128B leading-zero numeric ID must not be dropped");
    let plain_acc =
        extract_object_access("PUT", "/users/101", "", &[], Some(&op), None, &[]).unwrap();
    assert_eq!(padded_acc.numeric_id, Some(101));
    assert_eq!(padded_acc.id_hash, plain_acc.id_hash);
    assert_eq!(padded_acc.cluster_id_hash, plain_acc.cluster_id_hash);

    // Round 3 Alert 1: Leading '+'-signed integers (`+101`, `+000101`) canonicalize identically
    // in both strict OpenAPI mode and zero-spec mode (`template_segment`).
    for signed in ["+101", "+000101"] {
        let s_op_acc = extract_object_access(
            "PUT",
            &format!("/users/{signed}"),
            "",
            &[],
            Some(&op),
            None,
            &[],
        )
        .expect("signed numeric ID must extract in contract mode");
        assert_eq!(s_op_acc.numeric_id, Some(101));
        assert_eq!(s_op_acc.id_hash, plain_acc.id_hash);

        let zs_plain =
            extract_object_access("GET", "/v1/orders/101", "", &[], None, None, &[]).unwrap();
        let zs_signed = extract_object_access(
            "GET",
            &format!("/v1/orders/{signed}"),
            "",
            &[],
            None,
            None,
            &[],
        )
        .expect("signed numeric ID must extract in zero-spec mode");
        assert_eq!(zs_signed.resource, zs_plain.resource);
        assert_eq!(zs_signed.numeric_id, Some(101));
        assert_eq!(zs_signed.id_hash, zs_plain.id_hash);
    }

    // Round 3 Alert 2: Prepending >16 decoy session cookies must still retain the
    // trailing real session cookie in `alt_hashes` (last-cookie-wins upstreams).
    let mut decoy_cookie = String::new();
    for i in 0..24 {
        decoy_cookie.push_str(&format!("session_id=decoy-{i}; "));
    }
    decoy_cookie.push_str("session_id=real-victim-sess");
    let flooded = ActorIdentity::resolve(None, Some(&decoy_cookie), &names, ip, None);
    assert!(
        flooded.alt_hashes.contains(&real.hash),
        "trailing real session cookie must stay in alt_hashes past 24 decoys"
    );
    assert!(
        bola.check_blocked(&flooded, &probe, 1_002).is_some(),
        "prepending 24 decoy session cookies must not evade active BOLA block"
    );

    // Also verify zero-spec query mode keeps >128B leading-zero numeric IDs.
    let q_acc = extract_object_access(
        "GET",
        "/v1/orders",
        &format!("order_id={padded_id}"),
        &[],
        None,
        None,
        &["order_id".into()],
    )
    .expect(">128B query object ID must not be dropped");
    assert_eq!(q_acc.numeric_id, Some(101));

    // Alert 4: Case-variant keys (`{"ID":"101","id":"999"}`) and shadowed duplicate keys
    // (`{"id":"999","id":"101"}`, `{"user":{"role":"admin"},"user":{}}`) are caught.
    let matched = spec
        .evaluate_request(&ContractRequest {
            method: "PUT",
            path: "/users/101",
            query: "",
            headers: &[],
            principal_id: None,
            principal_scopes: &[],
            principal_auth: None,
            claims: &empty_claims,
            require_verified_principal: false,
            verified_client_cert: false,
        })
        .matched
        .unwrap();

    for (body, label) in [
        (
            br#"{"ID":"101","id":"999"}"#.as_slice(),
            "case-variant ID/id",
        ),
        (
            br#"{"ID":null,"id":"999"}"#.as_slice(),
            "case-variant null ID/id",
        ),
        (
            br#"{"id":"999","id":"101"}"#.as_slice(),
            "duplicate shadowed id",
        ),
    ] {
        let devs = matched.operation.evaluate_body_contract(
            Some("application/json"),
            body,
            &matched.path_values,
            &matched.query_values,
        );
        assert!(
            devs.iter()
                .any(|d| d.kind == DeviationKind::ParamLocationConflict),
            "{label} must trigger ParamLocationConflict: {devs:?}"
        );
    }

    let dup_ro = matched.operation.evaluate_body_contract(
        Some("application/json"),
        br#"{"user":{"role":"admin"},"user":{}}"#,
        &matched.path_values,
        &matched.query_values,
    );
    assert!(
        dup_ro
            .iter()
            .any(|d| d.kind == DeviationKind::ReadOnlyMassAssignment),
        "duplicate shadowed readOnly field must trigger ReadOnlyMassAssignment: {dup_ro:?}"
    );
}

#[test]
fn sensitive_scanner_encodings_duplicate_keys_depth_key_secrets_and_status_gating() {
    use wafi_core::api::{
        ResponseScanOutcome, SensitiveDataConfig, SensitiveDataMode, SensitiveDataScanner,
        is_json_content_type, is_ndjson_content_type,
    };

    // Alert 5: Content-Type matching (RFC 9110 types + NDJSON).
    assert!(is_json_content_type("application/json; charset=utf-16le"));
    assert!(is_json_content_type("text/json"));
    assert!(is_json_content_type("application/problem+json"));
    assert!(is_ndjson_content_type("application/x-ndjson"));
    assert!(is_ndjson_content_type("application/ndjson; charset=utf-8"));

    let scanner = SensitiveDataScanner::compile(SensitiveDataConfig {
        sample: 1.0,
        max_bytes: 262_144,
        detectors: vec!["default".into()],
        mode: SensitiveDataMode::Redact,
        ..Default::default()
    })
    .unwrap();

    // Alert 5a: UTF-8 BOM + lone surrogate `\uD800` inside JSON string still scanned & redacted.
    let mut bom_surrogate = vec![0xEF, 0xBB, 0xBF];
    bom_surrogate.extend_from_slice(br#"{"note":"prefix\uD800 AKIAIOSFODNN7EXAMPLE"}"#);
    match scanner.scan_response_bytes(Some("application/json"), &bom_surrogate) {
        ResponseScanOutcome::Scanned(res) => {
            assert!(res.hits.iter().any(|h| h.kind == "aws_access_key"));
            let out = String::from_utf8(res.redacted_body.unwrap()).unwrap();
            assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        }
        other => panic!("expected Scanned, got {other:?}"),
    }

    // Alert 5b: UTF-16LE with BOM scanned & redacted to UTF-8 JSON.
    let utf16_src = r#"{"secret":"AKIAIOSFODNN7EXAMPLE"}"#;
    let mut utf16_le = vec![0xFF, 0xFE];
    for u in utf16_src.encode_utf16() {
        utf16_le.extend_from_slice(&u.to_le_bytes());
    }
    match scanner.scan_response_bytes(Some("application/json; charset=utf-16le"), &utf16_le) {
        ResponseScanOutcome::Scanned(res) => {
            assert!(res.hits.iter().any(|h| h.kind == "aws_access_key"));
            let out = String::from_utf8(res.redacted_body.unwrap()).unwrap();
            assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        }
        other => panic!("expected Scanned for UTF-16LE, got {other:?}"),
    }

    // Alert 5c: NDJSON multi-line response scanned & redacted line-by-line.
    let ndjson = b"{\"ok\":1}\n{\"email\":\"leak@example.com\"}\n";
    match scanner.scan_response_bytes(Some("application/x-ndjson"), ndjson) {
        ResponseScanOutcome::Scanned(res) => {
            assert!(res.hits.iter().any(|h| h.kind == "email"));
            let out = String::from_utf8(res.redacted_body.unwrap()).unwrap();
            assert!(!out.contains("leak@example.com"));
            assert_eq!(out.lines().count(), 2);
        }
        other => panic!("expected Scanned for NDJSON, got {other:?}"),
    }

    // Alert 5d: Malformed JSON with trailing garbage returns MalformedJson (fail-closed) with raw hits.
    let trailing = br#"{"key":"AKIAIOSFODNN7EXAMPLE"} garbage"#;
    match scanner.scan_response_bytes(Some("application/json"), trailing) {
        ResponseScanOutcome::MalformedJson { raw_hits } => {
            assert!(raw_hits.iter().any(|h| h.kind == "aws_access_key"));
        }
        other => panic!("expected MalformedJson, got {other:?}"),
    }

    // Alert 6: Shadowed duplicate JSON keys (`{"k":"secret","k":"benign"}`) detected & deduplicated!
    let dup_json = br#"{"k":"AKIAIOSFODNN7EXAMPLE","k":"benign"}"#;
    match scanner.scan_response_bytes(Some("application/json"), dup_json) {
        ResponseScanOutcome::Scanned(res) => {
            assert!(res.hits.iter().any(|h| h.kind == "aws_access_key"));
            let out = String::from_utf8(res.redacted_body.unwrap()).unwrap();
            assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        }
        other => panic!("expected Scanned for duplicate JSON keys, got {other:?}"),
    }

    // Alert 7: Strings > 16 KiB are NOT skipped, AND nesting depth > 128 marks `truncated = true`.
    let long_val = format!("{} AKIAIOSFODNN7EXAMPLE", "a".repeat(20_000));
    let long_json = format!(r#"{{"blob":"{long_val}"}}"#);
    match scanner.scan_response_bytes(Some("application/json"), long_json.as_bytes()) {
        ResponseScanOutcome::Scanned(res) => {
            assert!(res.hits.iter().any(|h| h.kind == "aws_access_key"));
            let out = String::from_utf8(res.redacted_body.unwrap()).unwrap();
            assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        }
        other => panic!("expected Scanned for >16KiB string, got {other:?}"),
    }
    let mut deep = String::new();
    for _ in 0..135 {
        deep.push('[');
    }
    deep.push('1');
    for _ in 0..135 {
        deep.push(']');
    }
    match scanner.scan_response_bytes(Some("application/json"), deep.as_bytes()) {
        ResponseScanOutcome::Scanned(res) => assert!(res.truncated),
        ResponseScanOutcome::MalformedJson { .. } => {}
        other => panic!("expected truncated or MalformedJson at depth 135, got {other:?}"),
    }

    // Alert 8: Secret/PII inside a JSON object KEY is detected, redacted, and sanitized in `hit.path`!
    let key_secret = br#"{"AKIAIOSFODNN7EXAMPLE\nlog-inject":"ok"}"#;
    match scanner.scan_response_bytes(Some("application/json"), key_secret) {
        ResponseScanOutcome::Scanned(res) => {
            assert!(res.hits.iter().any(|h| h.kind == "aws_access_key"));
            for h in &res.hits {
                assert!(
                    !h.path.contains("AKIAIOSFODNN7EXAMPLE"),
                    "raw key leaked in path: {}",
                    h.path
                );
                assert!(
                    !h.path.contains('\n'),
                    "newline leaked in path: {:?}",
                    h.path
                );
            }
            let out = String::from_utf8(res.redacted_body.unwrap()).unwrap();
            assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        }
        other => panic!("expected Scanned for key secret, got {other:?}"),
    }

    // Alert 9: 404/405/501 responses do not create new Inventory entries.
    let inv = Inventory::default();
    let hit = wafi_core::api::SensitiveFieldHit {
        path: "$.err".into(),
        kind: "email".into(),
        class: "pii",
    };
    inv.record_sensitive_fields_for_status(100, "GET", "/never-existed", 404, &[hit]);
    let list = inv.list();
    assert!(list["endpoints"].as_array().unwrap().is_empty());
    assert_eq!(list["summary"]["sensitive_endpoints"], 0);
}

#[test]
fn non_ascii_content_type_longest_secret_span_and_write_only_checks() {
    use wafi_core::api::{
        DeviationKind, ResponseScanOutcome, SensitiveDataConfig, SensitiveDataMode,
        SensitiveDataScanner, Spec, is_json_content_type,
    };

    // Alert 1: Non-ASCII / lossy UTF-8 obs-text Content-Type must not panic on `+json` suffix check.
    assert!(!is_json_content_type("text/\u{FFFD}abcd"));
    assert!(!is_json_content_type("text/éabcd"));
    assert!(is_json_content_type("application/vnd.é+json"));

    // Alert 2: Longer enclosing secret beats shorter inner secret (`connection_string_password`
    // and `azure_storage_key` over inner `aws_access_key`).
    let scanner = SensitiveDataScanner::compile(SensitiveDataConfig {
        sample: 1.0,
        max_bytes: 262_144,
        detectors: vec!["default".into()],
        mode: SensitiveDataMode::Redact,
        ..Default::default()
    })
    .unwrap();
    let conn = br#"{"dsn":"Server=db;Password=AKIAIOSFODNN7EXAMPLE!RealDbSecret99;"}"#;
    match scanner.scan_response_bytes(Some("application/json"), conn) {
        ResponseScanOutcome::Scanned(res) => {
            let out = String::from_utf8(res.redacted_body.unwrap()).unwrap();
            assert!(
                !out.contains("RealDbSecret99"),
                "longer connection_string_password must not be suppressed by aws_access_key: {out}"
            );
        }
        other => panic!("expected Scanned for conn string, got {other:?}"),
    }

    // Alert 3: `writeOnly` BOPLA check catches lone UTF-16 surrogates, NDJSON lines,
    // shadowed duplicate parent keys, and fails closed on malformed JSON.
    let spec = Spec::compile(
        &wafi_core::api::parse_openapi_text(
            r#"
openapi: "3.0.3"
info: { title: "bopla-r2", version: "1" }
paths:
  /users/{id}:
    get:
      parameters:
        - name: id
          in: path
          required: true
          schema: { type: string }
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  password_hash: { type: string, writeOnly: true }
                  user:
                    type: object
                    properties:
                      password_hash: { type: string, writeOnly: true }
"#,
        )
        .unwrap(),
    )
    .unwrap();
    let op = spec.find_operation("GET", "/users/1").unwrap();

    for (ct, body, label) in [
        (
            "application/json",
            br#"{"password_hash":"$2b$12$secret","x":"\uD800"}"#.as_slice(),
            "lone surrogate alongside writeOnly field",
        ),
        (
            "application/x-ndjson",
            b"{\"ok\":true}\n{\"password_hash\":\"$2b$12$secret\"}\n".as_slice(),
            "NDJSON line with writeOnly field",
        ),
        (
            "application/json",
            br#"{"user":{"password_hash":"$2b$12$secret"},"user":{"name":"alice"}}"#.as_slice(),
            "shadowed duplicate parent key with writeOnly field",
        ),
        (
            "application/json",
            br#"{"password_hash": truncated"#.as_slice(),
            "malformed JSON fail-closed on writeOnly endpoint",
        ),
    ] {
        let devs = op.check_response_contract(200, Some(ct), Some(body));
        assert!(
            devs.iter()
                .any(|d| d.kind == DeviationKind::WriteOnlyDataExposure),
            "{label} must emit WriteOnlyDataExposure: {devs:?}"
        );
    }

    // Clean benign JSON scalar and clean NDJSON pass without false positives.
    assert!(
        op.check_response_contract(200, Some("application/json"), Some(b"{\"name\":\"alice\"}"))
            .is_empty()
    );
    assert!(
        op.check_response_contract(
            200,
            Some("application/x-ndjson"),
            Some(b"{\"name\":\"alice\"}\n{\"name\":\"bob\"}\n"),
        )
        .iter()
        .all(|d| d.kind != DeviationKind::WriteOnlyDataExposure)
    );
}

/// A principal an external authenticator names (no verified method) gets
/// the same verdict whatever else the request carries: a query string
/// (`?page=1`) or an ordinary header used to count as a credential hint, so
/// the same caller passed on `/orders/42` and got 401 on `/orders?page=1`.
/// Credentials of a declared scheme still have to match the operation's.
#[test]
fn unverified_principal_verdict_does_not_depend_on_the_query() {
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: shop, version: "1"}
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
    apiKey: {type: apiKey, in: header, name: x-api-key}
paths:
  /orders:
    get:
      parameters:
        - {name: page, in: query, schema: {type: integer}}
  /orders/{id}:
    get: {}
"##,
    );
    let claims = BTreeMap::new();
    let call = |path: &'static str, query: &'static str, headers: &[(String, String)]| {
        spec.check_request(&ContractRequest {
            method: "GET",
            path,
            query,
            headers,
            principal_id: Some("u-1"),
            principal_scopes: &[],
            principal_auth: None,
            claims: &claims,
            require_verified_principal: false,
            verified_client_cert: false,
        })
        .map(|_| ())
        .map_err(|e| e.kind)
    };
    let accept = vec![("accept".to_string(), "application/json".to_string())];
    let bearer = vec![("authorization".to_string(), "Bearer t".to_string())];
    let api_key = vec![("x-api-key".to_string(), "k".to_string())];
    for (path, query) in [("/orders", "page=1"), ("/orders/42", "")] {
        assert_eq!(call(path, query, &[]), Ok(()), "{path}");
        assert_eq!(call(path, query, &accept), Ok(()), "{path}");
        assert_eq!(call(path, query, &bearer), Ok(()), "{path}");
        // Another scheme's credentials do not satisfy bearerAuth.
        assert_eq!(
            call(path, query, &api_key),
            Err(DeviationKind::AuthViolation),
            "{path}"
        );
    }
}

/// What the inventory tells an operator to act on: why an endpoint is a
/// zombie, and how risky a shadow one is.
#[test]
fn reconciliation_gives_each_endpoint_its_reason_and_risk() {
    let spec = compile_yaml(
        r#"
openapi: 3.0.3
info: {title: shop, version: "2"}
paths:
  /api/v1/items:
    get: {responses: {"200": {description: ok}}}
  /api/v2/items:
    get: {responses: {"200": {description: ok}}}
  /api/v2/export:
    delete: {deprecated: true, responses: {"200": {description: ok}}}
  /api/v2/import:
    post: {deprecated: true, responses: {"200": {description: ok}}}
  /api/v2/yearly-report:
    get: {responses: {"200": {description: ok}}}
  /api/v2/never-called:
    get: {responses: {"200": {description: ok}}}
"#,
    );
    let start = 1_700_000_000u64;
    let cfg = ApiConfig {
        zombie_after_secs: 30 * 86_400,
        shadow_min_calls: 2,
        shadow_min_sources: 2,
        ..Default::default()
    };
    let inventory = Inventory::new_at(start);
    let call = |method, path, status, authenticated, at, source: u8| {
        let ip = IpAddr::from([198, 51, 100, source]);
        inventory.record_detailed(
            100,
            method,
            path,
            "",
            None,
            &[],
            Some(ip),
            authenticated,
            status,
            at,
        );
    };
    let now = start + 40 * 86_400;
    call("GET", "/api/v2/yearly-report", 200, true, start, 1);
    call("GET", "/api/v2/items", 200, true, now, 1);
    call("DELETE", "/api/v2/export", 200, true, now, 1);
    for n in 0..12 {
        // Shadow: anyone, writing, from several places.
        call("POST", "/api/internal/reset", 200, false, now, 1 + n % 4);
    }
    for n in 0..2 {
        // Shadow: answers nobody.
        call("GET", "/beta/things", 403, true, now, 1 + n);
        // Seen once from one place: noise.
    }
    call("GET", "/probe", 200, false, now, 9);

    let report = inventory.reconcile_at(Some(&spec), &cfg, now);
    let find = |list: &str, method: &str, path: &str| {
        report[list]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["method"] == method && e["path"] == path)
            .unwrap_or_else(|| panic!("{method} {path} in {list}: {report}"))
            .clone()
    };
    for (list, method, path, reason) in [
        (
            "endpoints",
            "GET",
            "/api/v2/yearly-report",
            "inactive_timeout",
        ),
        (
            "endpoints",
            "DELETE",
            "/api/v2/export",
            "deprecated_in_contract",
        ),
        (
            "zombies",
            "POST",
            "/api/v2/import",
            "deprecated_in_contract",
        ),
        (
            "zombies",
            "GET",
            "/api/v1/items",
            "legacy_version_coexistence",
        ),
        (
            "zombies",
            "GET",
            "/api/v2/never-called",
            "no_traffic_within_ttl",
        ),
    ] {
        let entry = find(list, method, path);
        assert_eq!(entry["lifecycle"], "zombie", "{method} {path}");
        assert_eq!(entry["zombie_reason"], reason, "{method} {path}");
    }
    let open = find("endpoints", "POST", "/api/internal/reset");
    assert_eq!(
        (open["lifecycle"].as_str(), open["risk"].as_str()),
        (Some("shadow"), Some("high"))
    );
    assert_eq!(
        open["risk_reasons"],
        json!([
            "serves_2xx_data",
            "unauthenticated_2xx",
            "mutating_method",
            "sustained_traffic"
        ])
    );
    let closed = find("endpoints", "GET", "/beta/things");
    assert_eq!(closed["risk"], "low");
    assert_eq!(report["summary"]["shadow_high_risk"], 1);
    assert_eq!(report["summary"]["filtered_noise"], 1);

    // Before the time to live has passed, never called is only idle.
    let early = inventory.reconcile_at(Some(&spec), &cfg, start + 86_400);
    assert!(early["summary"]["documented_idle"].as_u64().unwrap() >= 1);
}

/// What a session was given counts only for its window, and remembering it
/// takes bounded memory.
#[test]
fn provenance_lasts_one_window_and_the_session_table_is_bounded() {
    let spec = compile_yaml(
        r#"
openapi: 3.0.3
info: {title: orders, version: "1"}
paths:
  /v1/orders/{orderId}:
    get:
      parameters:
        - {name: orderId, in: path, required: true, schema: {type: string}}
"#,
    );
    let cfg = ApiConfig {
        bola: Some(BolaConfig {
            provenance: true,
            window_secs: 60,
            max_sessions: 2,
            ..Default::default()
        }),
        ..Default::default()
    };
    let api = SiteApi::with_spec(cfg, Some(spec)).unwrap();
    let spec = api.current_spec().unwrap();
    let bola = api.bola.as_ref().unwrap();
    let op = spec.find_operation("GET", "/v1/orders/1").unwrap();
    let access = |id: &str| {
        let path = format!("/v1/orders/{id}");
        extract_object_access("GET", &path, "", &[], Some(&op), None, &[]).unwrap()
    };
    let actor = |name: &str| {
        let ip: IpAddr = "198.51.100.20".parse().unwrap();
        ActorIdentity::resolve(Some(name), None, &[], ip, None)
    };
    let issue = |who: &ActorIdentity, now| {
        bola.record_issued_from_json(who, &op.response_id_fields, br#"{"orderId":"1042"}"#, now);
    };
    let now = 1_700_000_000u64;

    let first = actor("first");
    issue(&first, now);
    assert!(bola.is_unissued_object(&first, &access("9999"), now));
    assert!(!bola.is_unissued_object(&first, &access("1042"), now));
    // Four windows on, the session is forgotten, not held against it.
    assert!(!bola.is_unissued_object(&first, &access("9999"), now + 240));

    // Far more sessions than the table holds: the newest is still tracked,
    // and only as many as the table takes.
    let actors: Vec<_> = (0..50).map(|n| actor(&format!("user-{n}"))).collect();
    for who in &actors {
        issue(who, now);
    }
    assert!(bola.is_unissued_object(&actors[49], &access("9999"), now));
    let held = actors
        .iter()
        .filter(|who| bola.is_unissued_object(who, &access("9999"), now))
        .count();
    assert!(held <= 2, "{held} sessions held");
}

/// Provenance as APIs hand out IDs: a plain `id`, another spelling of the
/// parameter's name, a listing with no object in its path, and several IDs in
/// one request, each looked up on its own (#210).
#[test]
fn provenance_knows_ids_however_a_response_names_them() {
    let spec = compile_yaml(
        r#"
openapi: 3.0.3
info: {title: shop, version: "1"}
paths:
  /v1/orders:
    get:
      responses: {"200": {description: ok}}
  /v1/orders/{id}:
    get:
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
  /v1/users/{userId}/invoices/{invoice_id}:
    get:
      parameters:
        - {name: userId, in: path, required: true, schema: {type: string}}
        - {name: invoice_id, in: path, required: true, schema: {type: string}}
"#,
    );
    let cfg = ApiConfig {
        bola: Some(BolaConfig {
            provenance: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let api = SiteApi::with_spec(cfg, Some(spec)).unwrap();
    let spec = api.current_spec().unwrap();
    let bola = api.bola.as_ref().unwrap();
    let listing = spec.find_operation("GET", "/v1/orders").unwrap();
    let ip: IpAddr = "198.51.100.21".parse().unwrap();
    let who = ActorIdentity::resolve(Some("u7"), None, &[], ip, None);
    let now = 1_700_000_000u64;
    // The listing has no object of its own; what it lists is still issued,
    // under `id`, the contract's names in any spelling, and `order_id`.
    bola.record_issued_from_json(
        &who,
        &listing.response_id_fields,
        br#"{"items":[{"id":11},{"order_id":"12"},{"InvoiceID":"900","user-id":42}]}"#,
        now,
    );
    let unissued = |path: &str, principal: Option<&str>| {
        let op = spec.find_operation("GET", path).unwrap();
        let access =
            extract_object_access("GET", path, "", &[], Some(&op), principal, &[]).unwrap();
        bola.is_unissued_object(&who, &access, now)
    };
    for issued in [
        "/v1/orders/11",
        "/v1/orders/12",
        "/v1/users/42/invoices/900",
        "/v1/users/42/invoices/0011",
    ] {
        assert!(!unissued(issued, None), "{issued}");
    }
    // One unissued ID among several is enough.
    for other in [
        "/v1/orders/13",
        "/v1/users/42/invoices/901",
        "/v1/users/43/invoices/900",
    ] {
        assert!(unissued(other, None), "{other}");
    }
    // The caller's own ID need not have been issued to them; the rest must.
    assert!(!unissued("/v1/users/7/invoices/900", Some("7")));
    assert!(unissued("/v1/users/7/invoices/901", Some("7")));
    // A name issued for one thing does not stand for another.
    bola.record_issued_from_json(
        &who,
        &listing.response_id_fields,
        br#"{"invoiceId":55}"#,
        now,
    );
    assert!(!unissued("/v1/users/42/invoices/55", None));
    assert!(unissued("/v1/orders/55", None));
}

/// Each way a contract says what a field holds (#196): `x-wafi-kind` over a
/// media type over a format; `allOf` adds, `anyOf` and `oneOf` say nothing.
#[test]
fn a_contract_declares_field_kinds() {
    let spec = compile_yaml(
        r##"
openapi: 3.0.3
info: {title: docs, version: "1"}
paths:
  /v1/pages:
    parameters:
      - {name: q, in: query, schema: {type: string, format: uri-reference}}
    post:
      parameters:
        - {name: q, in: query, x-wafi-kind: code, schema: {type: string, format: uri}}
        - {name: tags, in: query, schema: {type: array, items: {type: string, contentMediaType: text/x-python}}}
        - {name: "a.b", in: query, schema: {type: string, format: uri}}
        - {name: n, in: query, schema: {type: integer, format: uri}}
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - {$ref: "#/components/schemas/Base"}
                - type: object
                  properties:
                    md: {type: string, contentMediaType: Text/Markdown}
                    html: {type: string, contentMediaType: "text/html;x=1"}
                    link: {type: string, format: uri}
                    both: {type: string, contentMediaType: text/html, x-wafi-kind: url}
                    plain: {type: string, format: uri, x-wafi-kind: plain}
                    rows: {type: array, items: {type: array, items: {type: string, x-wafi-kind: richtext}}}
                    search: {type: object, x-wafi-kind: querydsl, properties: {inner: {x-wafi-kind: code}}}
                    either: {anyOf: [{type: string, x-wafi-kind: code}, {type: string}]}
                    "x.y": {type: string, x-wafi-kind: code}
                    clash: {type: string, contentMediaType: text/html}
components:
  schemas:
    Base:
      type: object
      properties:
        clash: {type: string, format: uri}
"##,
    );
    let op = spec.find_operation("POST", "/v1/pages").unwrap();
    let got: Vec<(&str, &str)> = op
        .kinds
        .iter()
        .map(|f| (f.field.as_str(), f.kind.as_str()))
        .collect();
    let mut want = vec![
        ("query.q", "code"),
        ("query.tags", "code"),
        ("body.md", "code"),
        ("body.html", "richtext"),
        ("body.link", "url"),
        ("body.both", "url"),
        ("body.rows[][]", "richtext"),
        ("body.search.**", "querydsl"),
    ];
    let mut got = got;
    got.sort_unstable();
    want.sort_unstable();
    assert_eq!(got, want);

    let doc = wafi_common::yaml::to_json(
        r#"
openapi: 3.0.3
info: {title: bad, version: "1"}
paths:
  /x:
    get:
      parameters:
        - {name: q, in: query, schema: {type: string, x-wafi-kind: markdown}}
"#,
    )
    .unwrap();
    let error = Spec::compile(&doc)
        .err()
        .expect("an unknown kind is refused");
    assert!(format!("{error:#}").contains("x-wafi-kind"), "{error:#}");
}

/// The inventory suggests a kind for a field that carries documentation from
/// many sources, and only then; it applies nothing (#197).
#[test]
fn documentation_fields_are_suggested_a_kind() {
    const DOC: &str = "## Upgrade\n\nRun the following command to see which pods are \
        running in the namespace before you upgrade the cluster, then wait for them.\n\n\
        ```\nkubectl get pods\n```\n";
    const HTML: &str = "<h2>Upgrade</h2><p>Read these notes before you upgrade the \
        cluster, and wait until every one of the pods has been restarted.</p><p>Then \
        check the <a href=\"/status\">status page</a> once more.</p>";
    let inventory = Inventory::new_at(1_000);
    let call = |path: &str, source: u8, body: &str| {
        let ip: IpAddr = format!("198.51.100.{source}").parse().unwrap();
        inventory.record_detailed(
            100,
            "POST",
            path,
            "",
            Some("application/json"),
            &[],
            Some(ip),
            false,
            200,
            2_000,
        );
        inventory.observe_body("POST", path, body.as_bytes(), ip);
    };
    let page = |content: &str, html: &str, title: &str| {
        json!({"content": content, "sections": [{"html": html}], "title": title}).to_string()
    };
    for n in 0..30u8 {
        call("/pages", n % 12, &page(DOC, HTML, "Upgrading a cluster"));
        // One source floods another endpoint.
        call("/notes", 7, &page(DOC, HTML, "note"));
        // Documentation is a small part of what this field takes.
        let text = if n % 3 == 0 { DOC } else { "hello there" };
        call("/chat", n, &json!({"text": text}).to_string());
    }
    let report = inventory.reconcile_at(None, &ApiConfig::default(), 3_000);
    let suggestions = |path: &str| {
        report["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["path"] == path)
            .unwrap()["kind_suggestions"]
            .clone()
    };
    let pages = suggestions("/pages");
    let got: Vec<(&str, &str)> = pages
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["field"].as_str().unwrap(), s["kind"].as_str().unwrap()))
        .collect();
    assert_eq!(
        got,
        [
            ("body.content", "code"),
            ("body.sections[].html", "richtext")
        ]
    );
    // An estimate (HLL), from 12 sources.
    assert!(pages[0]["distinct_sources"].as_u64() >= Some(8), "{pages}");
    assert_eq!(
        pages[0]["contract"],
        "paths./pages.post.requestBody.content.application/json.schema.properties.content.x-wafi-kind: code"
    );
    assert_eq!(
        pages[1]["contract"],
        "paths./pages.post.requestBody.content.application/json.schema.properties.sections.items.properties.html.x-wafi-kind: richtext"
    );
    assert_eq!(suggestions("/notes"), json!([]));
    assert_eq!(suggestions("/chat"), json!([]));
}

#[tokio::test]
async fn a_body_for_an_operation_that_declares_none_is_drift_and_still_checked() {
    let blocking = no_body_gateway("").await;
    assert_eq!(activate(&blocking, "").await, 200);
    for body in ["{}", r#"{"note":"x"}"#, "note=x"] {
        assert_eq!(activate(&blocking, body).await, 400, "{body}");
    }
    // With drift only recorded, the body is still compared with the URL.
    let detecting = no_body_gateway("[sites.app.api.policy]\nschema_drift = \"detect\"\n").await;
    for body in ["", "{}", r#"{"note":"x"}"#, r#"{"id":"7"}"#] {
        assert_eq!(activate(&detecting, body).await, 200, "{body}");
    }
    // Naming another object than the URL does.
    assert_eq!(activate(&detecting, r#"{"id":"8"}"#).await, 400);
}

/// A gateway holding `POST /items/{id}/activate`, which declares no body, to
/// its contract in `block` mode, with `policy` added.
async fn no_body_gateway(policy: &str) -> (std::net::SocketAddr, wafi_common::scratch::Scratch) {
    use crate::proxy_refusals::{Script, site, start, upstream};

    let dir = wafi_common::scratch::Scratch::dir("wafi-api-no-body");
    let contract = dir.join("openapi.yaml");
    std::fs::write(
        &contract,
        "openapi: 3.0.3\ninfo: {title: t, version: '1'}\npaths:\n  /items/{id}/activate:\n    \
         post:\n      parameters: [{name: id, in: path, required: true, schema: {type: string}}]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        format!(
            "[sites.app.api]\nmode = \"block\"\nopenapi = \"{}\"\n{policy}",
            contract.display()
        ),
    )
    .unwrap();
    let (up, _) = upstream(|_, _| Script::ok("done")).await;
    let config = format!(
        "admin_token_file = \"unused\"\n[security]\npolicy_file = \"{}\"\nstate_dir = \"{}\"\n{}",
        dir.join("policy.toml").display(),
        dir.display(),
        site(&[up], "")
    );
    let (gateway, _) = start(&config).await;
    (gateway, dir)
}

/// The status of that operation, sent `body`.
async fn activate(
    gateway: &(std::net::SocketAddr, wafi_common::scratch::Scratch),
    body: &str,
) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(gateway.0).await.unwrap();
    let request = format!(
        "POST /items/7/activate HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer t\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    String::from_utf8_lossy(&answer[9..12]).parse().unwrap()
}
