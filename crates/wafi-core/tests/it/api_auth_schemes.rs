//! OpenAPI security requirements as the API protection enforces them, one
//! scheme type at a time and combined: a credential of the wrong kind, an
//! empty one, a look-alike name or a partial AND-combination never
//! satisfies a requirement; a verified principal satisfies only the schemes
//! its authentication method can stand for; mutual TLS is never assumed.

use std::collections::BTreeMap;

use wafi_core::api::{ContractRequest, DeviationKind, Spec};
use wafi_core::ext::VerifiedAuthMethod;

fn spec() -> Spec {
    let doc = wafi_common::yaml::to_json(
        r#"
openapi: 3.0.3
info: {title: schemes, version: "1"}
components:
  securitySchemes:
    bearer: {type: http, scheme: bearer}
    basic: {type: http, scheme: basic}
    keyQ: {type: apiKey, in: query, name: api_key}
    keyC: {type: apiKey, in: cookie, name: sid}
    keyH: {type: apiKey, in: header, name: X-Key}
    oauth:
      type: oauth2
      flows: {clientCredentials: {tokenUrl: "https://idp.example/token", scopes: {read: r}}}
    mtls: {type: mutualTLS}
paths:
  /bearer: {get: {security: [{bearer: []}]}}
  /basic: {get: {security: [{basic: []}]}}
  /q: {get: {security: [{keyQ: []}]}}
  /c: {get: {security: [{keyC: []}]}}
  /h: {get: {security: [{keyH: []}]}}
  /both: {get: {security: [{keyH: [], keyQ: []}]}}
  /either: {get: {security: [{bearer: []}, {keyC: []}]}}
  /mtls: {get: {security: [{mtls: []}]}}
  /oauth: {get: {security: [{oauth: [read]}]}}
  /public: {get: {security: []}}
"#,
    )
    .unwrap();
    Spec::compile(&doc).unwrap()
}

/// The deviation an anonymous request (credentials checked for presence
/// only, as with an external authenticator) gets, if any.
fn anonymous(
    spec: &Spec,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
) -> Option<DeviationKind> {
    let headers: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let claims = BTreeMap::new();
    spec.check_request(&ContractRequest {
        method: "GET",
        path,
        query,
        headers: &headers,
        principal_id: None,
        principal_scopes: &[],
        principal_auth: None,
        claims: &claims,
        require_verified_principal: false,
        verified_client_cert: false,
    })
    .err()
    .map(|d| d.kind)
}

#[test]
fn presence_checks_want_the_right_credential_and_a_value() {
    let spec = spec();
    let auth = DeviationKind::AuthViolation;
    for (path, query, headers, expected) in [
        ("/public", "", vec![], None),
        ("/bearer", "", vec![("Authorization", "Bearer t0k3n")], None),
        ("/bearer", "", vec![("authorization", "bEaReR t0k3n")], None),
        ("/bearer", "", vec![], Some(auth)),
        (
            "/bearer",
            "",
            vec![("Authorization", "Basic dTpw")],
            Some(auth),
        ),
        ("/bearer", "", vec![("Authorization", "Bearer")], Some(auth)),
        (
            "/bearer",
            "",
            vec![("Authorization", "Bearer    ")],
            Some(auth),
        ),
        (
            "/bearer",
            "",
            vec![("Authorization", "Bearertoken")],
            Some(auth),
        ),
        (
            "/bearer",
            "",
            vec![("X-Authorization", "Bearer t")],
            Some(auth),
        ),
        ("/bearer", "access_token=t", vec![], Some(auth)),
        ("/basic", "", vec![("Authorization", "Basic dTpw")], None),
        ("/basic", "", vec![("Authorization", "Basic ")], Some(auth)),
        (
            "/basic",
            "",
            vec![("Authorization", "Bearer t")],
            Some(auth),
        ),
        ("/q", "api_key=k", vec![], None),
        // The key's parameter belongs to the security requirement, not to
        // the undeclared parameters (schema drift); another one still is.
        (
            "/q",
            "page=1&api_key=k",
            vec![],
            Some(DeviationKind::SchemaDrift),
        ),
        ("/q", "api%5Fkey=k", vec![], None),
        ("/q", "api_key=", vec![], Some(auth)),
        ("/q", "api_key", vec![], Some(auth)),
        ("/q", "API_KEY=k", vec![], Some(auth)),
        ("/q", "xapi_key=k", vec![], Some(auth)),
        ("/q", "", vec![("api_key", "k")], Some(auth)),
        ("/c", "", vec![("Cookie", "sid=s")], None),
        ("/c", "", vec![("cookie", "a=1; sid=s")], None),
        ("/c", "", vec![("Cookie", "sid=")], Some(auth)),
        ("/c", "", vec![("Cookie", "xsid=s")], Some(auth)),
        ("/c", "", vec![("Cookie", "SID=s")], Some(auth)),
        ("/c", "sid=s", vec![], Some(auth)),
        ("/h", "", vec![("x-key", "k")], None),
        ("/h", "", vec![("X-Key", "")], Some(auth)),
        ("/h", "", vec![("X-Key", "   ")], Some(auth)),
        ("/h", "", vec![("X-Keys", "k")], Some(auth)),
        ("/h", "X-Key=k", vec![], Some(auth)),
        // AND: both schemes of the branch, not one.
        ("/both", "api_key=k", vec![("X-Key", "k")], None),
        ("/both", "", vec![("X-Key", "k")], Some(auth)),
        ("/both", "api_key=k", vec![], Some(auth)),
        // OR: either branch.
        ("/either", "", vec![("Cookie", "sid=s")], None),
        ("/either", "", vec![("Authorization", "Bearer t")], None),
        ("/either", "", vec![("Cookie", "other=s")], Some(auth)),
        // Mutual TLS is never satisfied by anything in a request.
        (
            "/mtls",
            "",
            vec![("Authorization", "Bearer t"), ("X-Client-Cert", "x")],
            Some(auth),
        ),
        ("/mtls", "", vec![], Some(auth)),
    ] {
        assert_eq!(
            anonymous(&spec, path, query, &headers),
            expected,
            "{path}?{query} {headers:?}"
        );
    }
}

#[test]
fn without_a_verified_principal_nothing_passes_when_one_is_required() {
    let spec = spec();
    let claims = BTreeMap::new();
    for (path, query, headers) in [
        (
            "/bearer",
            "",
            vec![("Authorization".to_string(), "Bearer t".to_string())],
        ),
        ("/q", "api_key=k", vec![]),
        ("/c", "", vec![("Cookie".to_string(), "sid=s".to_string())]),
    ] {
        let r = spec.check_request(&ContractRequest {
            method: "GET",
            path,
            query,
            headers: &headers,
            principal_id: None,
            principal_scopes: &[],
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        });
        assert_eq!(
            r.err().map(|d| d.kind),
            Some(DeviationKind::AuthViolation),
            "{path}"
        );
    }
}

#[test]
fn a_verified_method_stands_only_for_matching_schemes() {
    let spec = spec();
    let claims = BTreeMap::new();
    let read = vec!["read".to_string()];
    let check = |path: &str, method: VerifiedAuthMethod, scopes: &[String]| {
        spec.check_request(&ContractRequest {
            method: "GET",
            path,
            query: "",
            headers: &[],
            principal_id: Some("p-1"),
            principal_scopes: scopes,
            principal_auth: Some(method),
            claims: &claims,
            require_verified_principal: true,
            verified_client_cert: false,
        })
        .err()
        .map(|d| d.kind)
    };
    let auth = Some(DeviationKind::AuthViolation);
    assert_eq!(
        check("/bearer", VerifiedAuthMethod::ApiKeyBearer, &[]),
        None
    );
    assert_eq!(check("/h", VerifiedAuthMethod::ApiKeyHeader, &[]), None);
    assert_eq!(
        check("/oauth", VerifiedAuthMethod::OAuth2Bearer, &read),
        None
    );
    // A key sent in a header is not a bearer token, nor the reverse.
    assert_eq!(
        check("/bearer", VerifiedAuthMethod::ApiKeyHeader, &[]),
        auth
    );
    assert_eq!(check("/h", VerifiedAuthMethod::ApiKeyBearer, &[]), auth);
    // An OAuth token without the scope: authenticated, not authorized.
    assert_eq!(
        check("/oauth", VerifiedAuthMethod::OAuth2Bearer, &[]),
        Some(DeviationKind::BflaScopeViolation)
    );
    // No verified method is a client certificate.
    for method in [
        VerifiedAuthMethod::ApiKeyBearer,
        VerifiedAuthMethod::ApiKeyHeader,
        VerifiedAuthMethod::OAuth2Bearer,
    ] {
        assert_eq!(check("/mtls", method, &[]), auth, "{method:?}");
    }
}
