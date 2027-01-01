//! Tokens bound to their sender: a certificate-bound token (RFC 8705) works
//! only over the client certificate it names.

use crate::common;

use std::collections::HashMap;
use std::sync::Arc;

use common::*;
use wafi_auth::Auth;
use wafi_auth::authenticate::{AuthError, Methods, Transport, authenticate, authenticate_request};
use wafi_auth::config::AuthConfig;
use wafi_auth::keys::KeyStore;
use wafi_auth::oauth::TokenError;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::sha256::Sha256;
use wafi_core::App;
use wafi_core::config::Config;
use wafi_http_types::{HeaderMap, HeaderValue};

fn auth_for(idp: &Idp, extra: &str) -> Arc<Auth> {
    let config: AuthConfig = toml::from_str(&format!(
        "[[oauth]]\nname = \"corp\"\nissuer = \"{}\"\naudiences = [\"{AUD}\"]\n{extra}",
        idp.base
    ))
    .unwrap();
    let app_config: Config = toml::from_str("admin_token_file = \"/dev/null\"").unwrap();
    let app = App::new(app_config, "admin-test-secret".into()).unwrap();
    Auth::new(
        app,
        config,
        KeyStore::from_entries(Vec::new()),
        HashMap::new(),
    )
    .unwrap()
}

fn bearer(token: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    h
}

#[tokio::test]
async fn a_certificate_bound_token_needs_its_certificate() {
    let key = TestKey::p256("k");
    let idp = Idp::start(&[&key]).await;
    let auth = auth_for(&idp, "");
    let cert = b"the client certificate the edge verified";
    let mut claims = idp.claims("alice");
    claims["cnf"] = json!({"x5t#S256": wafi_common::base64::encode_url(Sha256::digest(cert))});
    let headers = bearer(&key.sign(&claims));
    let over = |cert: Option<&'static [u8]>| Transport {
        client_cert: cert,
        ..Default::default()
    };

    let verified = authenticate_request(&auth, &headers, Methods::ALL, over(Some(cert)))
        .await
        .unwrap();
    assert_eq!(verified.id, "corp:alice");
    for transport in [over(None), over(Some(b"another certificate"))] {
        assert_eq!(
            authenticate_request(&auth, &headers, Methods::ALL, transport).await,
            Err(AuthError::InvalidToken(TokenError::Binding))
        );
    }
    assert_eq!(
        authenticate(&auth, &headers, Methods::ALL).await,
        Err(AuthError::InvalidToken(TokenError::Binding))
    );
}

#[tokio::test]
async fn required_and_off_sender_constraints() {
    let key = TestKey::p256("k");
    let idp = Idp::start(&[&key]).await;
    let plain = bearer(&key.sign(&idp.claims("u")));
    let required = auth_for(&idp, "sender_constraint = \"required\"\n");
    assert_eq!(
        authenticate(&required, &plain, Methods::ALL).await,
        Err(AuthError::InvalidToken(TokenError::Binding))
    );
    let mut claims = idp.claims("u");
    claims["cnf"] = json!({"x5t#S256": "A".repeat(43)});
    let bound = bearer(&key.sign(&claims));
    let off = auth_for(&idp, "sender_constraint = \"off\"\n");
    assert!(authenticate(&off, &bound, Methods::ALL).await.is_ok());
}

fn ath(token: &str) -> String {
    wafi_common::base64::encode_url(Sha256::digest(token.as_bytes()))
}

fn jkt(jwk: &Value) -> String {
    let member = |name: &str| jwk[name].as_str().unwrap().to_string();
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        member("x"),
        member("y")
    );
    wafi_common::base64::encode_url(Sha256::digest(canonical.as_bytes()))
}

const ITEMS: &str = "https://api.example.com/items";

fn proof(client: &TestKey, token: &str, method: &str, jti: &str) -> String {
    client.sign_raw(
        &json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": client.jwk()}),
        &json!({"htm": method, "htu": ITEMS, "iat": now(), "jti": jti, "ath": ath(token)}),
    )
}

fn presented(scheme: &str, token: &str, proofs: &[&str]) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        "authorization",
        HeaderValue::from_str(&format!("{scheme} {token}")).unwrap(),
    );
    for proof in proofs {
        h.append("dpop", HeaderValue::from_str(proof).unwrap());
    }
    h
}

#[tokio::test]
async fn a_dpop_bound_token_needs_a_fresh_proof_of_its_key() {
    let (issuer, client, thief) = (TestKey::p256("k"), TestKey::p256("c"), TestKey::p256("t"));
    let idp = Idp::start(&[&issuer]).await;
    let auth = auth_for(&idp, "");
    let mut claims = idp.claims("alice");
    claims["cnf"] = json!({"jkt": jkt(&client.jwk())});
    let token = issuer.sign(&claims);
    let post = Transport {
        client_cert: None,
        method: "POST",
        url: Some(ITEMS),
    };
    let check = |headers: HeaderMap| {
        let auth = auth.clone();
        async move { authenticate_request(&auth, &headers, Methods::ALL, post).await }
    };
    let refused = |e: TokenError| Err(AuthError::InvalidToken(e));

    let first = proof(&client, &token, "POST", "1");
    let ok = check(presented("DPoP", &token, &[&first])).await.unwrap();
    assert_eq!(ok.id, "corp:alice");
    // Used once.
    assert_eq!(
        check(presented("DPoP", &token, &[&first])).await,
        refused(TokenError::Proof)
    );
    // Not a bearer token, and no proof, two proofs, another key's or a
    // proof for another request.
    let fresh = proof(&client, &token, "POST", "2");
    assert_eq!(
        check(presented("Bearer", &token, &[&fresh])).await,
        refused(TokenError::Binding)
    );
    for proofs in [
        vec![],
        vec![fresh.as_str(), fresh.as_str()],
        vec!["not.a.proof"],
    ] {
        assert_eq!(
            check(presented("DPoP", &token, &proofs)).await,
            refused(TokenError::Proof),
            "{proofs:?}"
        );
    }
    for wrong in [
        proof(&thief, &token, "POST", "3"),
        proof(&client, &token, "GET", "4"),
        proof(&client, "another.access.token", "POST", "5"),
    ] {
        assert_eq!(
            check(presented("DPoP", &token, &[&wrong])).await,
            refused(TokenError::Proof)
        );
    }
    // Without the request's URL nothing proves it.
    assert_eq!(
        authenticate(&auth, &presented("DPoP", &token, &[&fresh]), Methods::ALL).await,
        refused(TokenError::Proof)
    );
    // The refusals did not use up the proof.
    assert!(check(presented("DPoP", &token, &[&fresh])).await.is_ok());
    // An unbound token is not a DPoP token.
    let plain = issuer.sign(&idp.claims("bob"));
    assert_eq!(
        check(presented(
            "DPoP",
            &plain,
            &[&proof(&client, &plain, "POST", "6")]
        ))
        .await,
        refused(TokenError::Binding)
    );
}
