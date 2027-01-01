//! Credentials at the gateway: the API keys file as the running gateway
//! reloads it, how presented keys are matched, and how `authenticate()`
//! picks the credential to check (API key or OAuth token) for a site that
//! accepts some methods and providers only.

use crate::common;

use std::collections::HashMap;
use std::sync::Arc;

use common::*;
use wafi_auth::Auth;
use wafi_auth::authenticate::{AuthError, Methods, authenticate};
use wafi_auth::config::AuthConfig;
use wafi_auth::keys::{KEY_PREFIX, KeyEntry, KeyFile, KeyStore, hash_secret, new_key};
use wafi_auth::oauth::TokenError;
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::VerifiedAuthMethod;
use wafi_http_types::{HeaderMap, HeaderValue};

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(
            k.parse::<wafi_http_types::header::HeaderName>().unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

fn auth_with(config: AuthConfig, keys: Vec<KeyEntry>) -> Arc<Auth> {
    let app_config: Config = toml::from_str("admin_token_file = \"/dev/null\"").unwrap();
    let app = App::new(app_config, "admin-test-secret".into()).unwrap();
    Auth::new(app, config, KeyStore::from_entries(keys), HashMap::new()).unwrap()
}

#[test]
fn a_broken_keys_file_keeps_the_keys_a_missing_one_revokes_them() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-auth-keyfile");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("keys.json");
    let (entry, secret) = new_key("svc", 60, 1000, 4, None);
    KeyFile {
        keys: vec![entry.clone()],
    }
    .write(&path)
    .unwrap();
    let store = KeyStore::open(path.clone()).unwrap();
    assert_eq!(store.authenticate(&secret).unwrap().id, entry.id);

    // A half-written or hand-broken file: the reload fails and the keys in
    // service stay (an operator's typo must not lock every client out).
    for broken in [
        "",
        "{",
        "{\"keys\": [{\"id\": 1}]}",
        "[]",
        "\u{feff}{\"keys\": []",
    ] {
        std::thread::sleep(std::time::Duration::from_millis(15));
        std::fs::write(&path, broken).unwrap();
        assert!(store.reload().is_err(), "accepted {broken:?}");
        store.reload_if_changed();
        assert!(
            store.authenticate(&secret).is_some(),
            "lost keys on {broken:?}"
        );
    }
    // A file not there yet is an empty key set; one that cannot be read
    // (a directory) is an error at start.
    let missing = KeyStore::open(dir.join("missing.json")).unwrap();
    assert!(missing.authenticate(&secret).is_none());
    std::fs::create_dir_all(dir.join("dir.json")).unwrap();
    assert!(KeyStore::open(dir.join("dir.json")).is_err());

    // The file removed: no keys (fail closed), not the last ones read.
    std::fs::remove_file(&path).unwrap();
    store.reload_if_changed();
    assert!(store.authenticate(&secret).is_none());
}

#[test]
fn only_the_exact_prefixed_secret_matches() {
    let (entry, secret) = new_key("svc", 60, 1000, 4, None);
    // An entry whose hash is of a secret without the key prefix, and one
    // whose hash is spelled in upper case: neither ever matches.
    let unprefixed = KeyEntry {
        id: "k_plain".into(),
        hash: hash_secret("plain-secret"),
        ..entry.clone()
    };
    let upper = KeyEntry {
        id: "k_upper".into(),
        hash: hash_secret(&format!("{KEY_PREFIX}upper")).to_uppercase(),
        ..entry.clone()
    };
    let store = KeyStore::from_entries(vec![entry.clone(), unprefixed, upper]);
    assert!(store.authenticate("plain-secret").is_none());
    assert!(store.authenticate(&format!("{KEY_PREFIX}upper")).is_none());
    assert!(store.authenticate(&secret).is_some());
    for near in [
        format!(" {secret}"),
        format!("{secret} "),
        format!("{secret}\0"),
        secret.to_uppercase(),
        secret[..secret.len() - 1].to_string(),
        format!("{secret}0"),
        KEY_PREFIX.to_string(),
        String::new(),
    ] {
        assert!(store.authenticate(&near).is_none(), "matched {near:?}");
    }
    // Keys are distinct and long enough not to be guessed.
    let (a, sa) = new_key("a", 1, 1, 1, None);
    let (b, sb) = new_key("b", 1, 1, 1, None);
    assert_ne!(a.id, b.id);
    assert_ne!(sa, sb);
    assert!(sa.len() >= KEY_PREFIX.len() + 48);
    assert!(!a.hash.contains(&sa[KEY_PREFIX.len()..]));
}

#[tokio::test]
async fn headers_carrying_a_key_are_read_one_way() {
    let (entry, secret) = new_key("svc", 60, 1000, 4, None);
    let auth = auth_with(AuthConfig::default(), vec![entry.clone()]);
    let ok = |h: HeaderMap| {
        let auth = auth.clone();
        async move { authenticate(&auth, &h, Methods::ALL).await }
    };
    // The `api-key` header is trimmed; the bearer token too.
    let found = ok(headers(&[("api-key", &format!("  {secret}\t"))]))
        .await
        .unwrap();
    assert_eq!(found.method, VerifiedAuthMethod::ApiKeyHeader);
    assert_eq!(found.claims["sub"], entry.id);
    let found = ok(headers(&[(
        "authorization",
        &format!("Bearer   {secret}  "),
    )]))
    .await
    .unwrap();
    assert_eq!(found.method, VerifiedAuthMethod::ApiKeyBearer);
    // Anything else around the key is not the key.
    for value in [
        format!("Bearer {secret} extra"),
        format!("Bearer {secret},Bearer {secret}"),
        format!("Basic {secret}"),
        format!("Bearer{secret}"),
        secret.clone(),
        "Bearer ".to_string(),
        "Bearer".to_string(),
    ] {
        let result = ok(headers(&[("authorization", &value)])).await;
        assert!(
            matches!(result, Err(AuthError::Missing | AuthError::InvalidKey)),
            "{value:?}: {result:?}"
        );
    }
    // No credential at all, or only other headers.
    assert_eq!(ok(HeaderMap::new()).await, Err(AuthError::Missing));
    assert_eq!(
        ok(headers(&[
            ("x-api-key", &secret),
            ("cookie", &format!("api-key={secret}"))
        ]))
        .await,
        Err(AuthError::Missing)
    );
    // An empty `api-key` next to a valid bearer key: the api-key header is
    // what is checked, and it fails.
    assert_eq!(
        ok(headers(&[
            ("api-key", ""),
            ("authorization", &format!("Bearer {secret}"))
        ]))
        .await,
        Err(AuthError::InvalidKey)
    );
}

fn oauth_config(idp: &Idp, name: &str) -> AuthConfig {
    toml::from_str(&format!(
        "[[oauth]]\nname = \"{name}\"\nissuer = \"{}\"\naudiences = [\"{AUD}\"]\nmodels = [\"small\"]\nrpm = 7\ntpm = 700\nmax_concurrency = 2\n",
        idp.base
    ))
    .unwrap()
}

#[tokio::test]
async fn oauth_callers_get_their_providers_quotas() {
    let key = TestKey::p256("k");
    let idp = Idp::start(&[&key]).await;
    let (api_key, secret) = new_key("svc", 60, 1000, 4, None);
    let auth = auth_with(oauth_config(&idp, "corp"), vec![api_key]);
    let bearer = |token: &str| headers(&[("authorization", &format!("Bearer {token}"))]);
    let token = key.sign(&idp.claims("alice"));

    let first = authenticate(&auth, &bearer(&token), Methods::ALL)
        .await
        .unwrap();
    assert_eq!(first.method, VerifiedAuthMethod::OAuth2Bearer);
    assert_eq!(first.id, "corp:alice");
    assert_eq!((first.rpm, first.tpm, first.max_concurrency), (7, 700, 2));
    assert!(first.allows_model("small") && !first.allows_model("large"));
    // One quota identity per caller, whichever token it presents.
    let again = authenticate(
        &auth,
        &bearer(&key.sign(&idp.claims("alice"))),
        Methods::ALL,
    )
    .await
    .unwrap();
    let quota = |e: &wafi_auth::keys::KeyEntry| (e.id.clone(), e.rpm, e.tpm, e.max_concurrency);
    assert_eq!(quota(&first), quota(&again));
    let bob = authenticate(&auth, &bearer(&key.sign(&idp.claims("bob"))), Methods::ALL)
        .await
        .unwrap();
    assert_ne!(first.id, bob.id);

    // A site that takes API keys only refuses the token, and the reverse.
    let keys_only = Methods {
        api_keys: true,
        providers: Some(&[]),
    };
    assert_eq!(
        authenticate(&auth, &bearer(&token), keys_only).await,
        Err(AuthError::InvalidKey)
    );
    let other = ["other".to_string()];
    let other_provider = Methods {
        api_keys: false,
        providers: Some(&other),
    };
    assert_eq!(
        authenticate(&auth, &bearer(&token), other_provider).await,
        Err(AuthError::InvalidToken(TokenError::Issuer))
    );
    assert_eq!(
        authenticate(&auth, &bearer(&secret), other_provider).await,
        Err(AuthError::InvalidKey)
    );
    assert_eq!(
        authenticate(&auth, &headers(&[("api-key", &secret)]), other_provider).await,
        Err(AuthError::InvalidKey)
    );
    // A forged token is an invalid token, not an unavailable provider.
    let forged = TestKey::p256("k").sign(&idp.claims("alice"));
    assert_eq!(
        authenticate(&auth, &bearer(&forged), Methods::ALL).await,
        Err(AuthError::InvalidToken(TokenError::BadSignature))
    );
}

#[tokio::test]
async fn an_unreachable_introspection_endpoint_is_unavailable_not_invalid() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-auth-unavailable");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("secret"), "s").unwrap();
    let config: AuthConfig = toml::from_str(&format!(
        "[[oauth]]\nname = \"corp\"\naudiences = [\"{AUD}\"]\nintrospection = {{ url = \"http://127.0.0.1:1/introspect\", client_id = \"c\", client_secret_file = \"{}\" }}\n",
        dir.join("secret").display()
    ))
    .unwrap();
    let auth = auth_with(config, vec![]);
    let h = headers(&[("authorization", "Bearer opaque-token")]);
    assert_eq!(
        authenticate(&auth, &h, Methods::ALL).await,
        Err(AuthError::Unavailable)
    );
    // Without any OAuth provider an unknown bearer token is just invalid.
    let plain = auth_with(AuthConfig::default(), vec![]);
    assert_eq!(
        authenticate(&plain, &h, Methods::ALL).await,
        Err(AuthError::InvalidKey)
    );
}
