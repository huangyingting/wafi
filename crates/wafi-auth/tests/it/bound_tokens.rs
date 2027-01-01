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
    Auth::new(app, config, KeyStore::from_entries(Vec::new()), HashMap::new()).unwrap()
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
    let over = |cert: Option<&'static [u8]>| Transport { client_cert: cert };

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
