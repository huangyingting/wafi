//! Bearer tokens from an identity provider, as an attacker presents them:
//! malformed and forged JWTs, algorithm and key confusion, time-claim
//! boundaries, key-refresh flooding, hostile discovery documents and
//! introspection answers. Each case checks the verdict (`TokenError`) and,
//! where it matters, what the validator asked the provider (no key fetch
//! or introspection call that an attacker could trigger at will, no token
//! sent to a provider the site does not accept).

use crate::common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::*;
use wafi_auth::oauth::{TokenError, Validator, looks_like_jwt};
use wafi_common::base64::encode_url as b64;
use wafi_common::json;
use wafi_common::json::Value;

#[tokio::test]
async fn malformed_tokens_are_refused_before_any_key_lookup() {
    let key = TestKey::rsa("k1");
    let idp = Idp::start(&[&key]).await;
    let v = validator(vec![jwt_provider("idp", &idp)]);
    let claims = idp.claims("u").to_string();
    let header = r#"{"alg":"RS256","kid":"k1"}"#;
    let cases: Vec<(String, TokenError)> = vec![
        // Not base64url, not JSON, not an object, no algorithm.
        ("eyJ!!!.eyJ.c2ln".into(), TokenError::Malformed),
        (
            format!("eyJ{}.{}.c2ln", "x".repeat(7), b64(&claims)),
            TokenError::Malformed,
        ),
        // Not even JWT-shaped (no `eyJ`): an opaque token nobody introspects.
        (assemble("[1,2]", &claims, "c2ln"), TokenError::Malformed),
        (
            assemble(r#"{"typ":"JWT"}"#, &claims, "c2ln"),
            TokenError::UnsupportedAlgorithm,
        ),
        (
            assemble(r#"{"alg":7}"#, &claims, "c2ln"),
            TokenError::UnsupportedAlgorithm,
        ),
        // Algorithms never accepted, in any spelling: none, HMAC (keyed
        // with the public key, the classic confusion), lower case.
        (
            assemble(r#"{"alg":"none"}"#, &claims, ""),
            TokenError::UnsupportedAlgorithm,
        ),
        (
            assemble(r#"{"alg":"None"}"#, &claims, ""),
            TokenError::UnsupportedAlgorithm,
        ),
        (
            assemble(r#"{"alg":"NONE"}"#, &claims, ""),
            TokenError::UnsupportedAlgorithm,
        ),
        (
            assemble(r#"{"alg":"HS256","kid":"k1"}"#, &claims, "c2ln"),
            TokenError::UnsupportedAlgorithm,
        ),
        (
            assemble(r#"{"alg":"HS512","kid":"k1"}"#, &claims, "c2ln"),
            TokenError::UnsupportedAlgorithm,
        ),
        (
            assemble(r#"{"alg":"rs256","kid":"k1"}"#, &claims, "c2ln"),
            TokenError::UnsupportedAlgorithm,
        ),
        (
            assemble(r#"{"alg":"ES256K","kid":"k1"}"#, &claims, "c2ln"),
            TokenError::UnsupportedAlgorithm,
        ),
        // The claims: not JSON, no issuer, an issuer that is not a string.
        (assemble(header, "not json", "c2ln"), TokenError::Malformed),
        (
            assemble(header, r#"{"sub":"u","aud":"api://wafi"}"#, "c2ln"),
            TokenError::Malformed,
        ),
        (
            assemble(header, r#"{"iss":42,"sub":"u"}"#, "c2ln"),
            TokenError::Malformed,
        ),
        (
            assemble(header, r#"{"iss":["a","b"],"sub":"u"}"#, "c2ln"),
            TokenError::Malformed,
        ),
        // A signature that is not base64url.
        (assemble(header, &claims, "%%%"), TokenError::Malformed),
        // An issuer nobody configured.
        (
            assemble(
                header,
                &idp.claims("u")
                    .to_string()
                    .replace(&idp.base, "https://evil.example"),
                "c2ln",
            ),
            TokenError::Issuer,
        ),
    ];
    for (token, expected) in cases {
        assert_eq!(v.validate(&token).await, Err(expected), "token {token}");
    }
    assert_eq!(
        idp.fetches() + idp.discovery_fetches.load(Ordering::SeqCst),
        0,
        "a token refused on its shape or issuer must not make the gateway call the provider"
    );
    // Four or more segments are not a JWT; without an introspection
    // endpoint nothing accepts them.
    let four = format!("{}.extra", key.sign(&idp.claims("u")));
    assert!(!looks_like_jwt(&four));
    assert_eq!(v.validate(&four).await, Err(TokenError::Malformed));
    // A valid token still works after all that.
    assert!(v.validate(&key.sign(&idp.claims("u"))).await.is_ok());
}

#[tokio::test]
async fn signatures_bind_header_and_claims() {
    let key = TestKey::rsa("k1");
    let idp = Idp::start(&[&key]).await;
    let v = validator(vec![jwt_provider("idp", &idp)]);
    let good = key.sign(&idp.claims("u"));
    assert!(v.validate(&good).await.is_ok());
    let (input, sig) = good.rsplit_once('.').unwrap();

    // Stripped, truncated, or another token's signature.
    assert_eq!(
        v.validate(&format!("{input}.")).await,
        Err(TokenError::BadSignature)
    );
    assert_eq!(
        v.validate(&format!("{input}.{}", &sig[..sig.len() / 8 * 4]))
            .await,
        Err(TokenError::BadSignature)
    );
    let other = key.sign(&idp.claims("someone-else"));
    let other_sig = other.rsplit_once('.').unwrap().1;
    assert_eq!(
        v.validate(&format!("{input}.{other_sig}")).await,
        Err(TokenError::BadSignature)
    );
    // The signature covers the header: switching RS256 to PS256 (same
    // key type) or dropping the key ID invalidates it.
    let payload = input.split('.').nth(1).unwrap();
    for header in [
        r#"{"typ":"JWT","alg":"PS256","kid":"k1"}"#,
        r#"{"typ":"JWT","alg":"RS256"}"#,
        // The same header with a space: other bytes, other signature input.
        r#"{"alg":"RS256", "kid":"k1","typ":"JWT"}"#,
    ] {
        assert_eq!(
            v.validate(&format!("{}.{payload}.{sig}", b64(header)))
                .await,
            Err(TokenError::BadSignature),
            "header {header}"
        );
    }
    // Padding added to the base64 segments is not a new token: the
    // signature is over the bytes as sent.
    let padded = v.validate(&format!("{input}=.{sig}")).await;
    assert!(
        matches!(
            padded,
            Err(TokenError::BadSignature | TokenError::Malformed)
        ),
        "{padded:?}"
    );
}

#[tokio::test]
async fn keys_are_used_only_with_their_own_algorithm() {
    let (rsa, ec, ec384, ed) = (
        TestKey::rsa("r"),
        TestKey::p256("e"),
        TestKey::p384("p"),
        TestKey::ed25519("d"),
    );
    let idp = Idp::start(&[&rsa, &ec, &ec384, &ed]).await;
    let v = validator(vec![jwt_provider("idp", &idp)]);
    let c = idp.claims("u");
    // Every supported algorithm with its own key type.
    for token in [
        rsa.sign(&c),
        rsa.sign_as("RS384", &c),
        rsa.sign_as("RS512", &c),
        rsa.sign_as("PS256", &c),
        rsa.sign_as("PS384", &c),
        rsa.sign_as("PS512", &c),
        ec.sign(&c),
        ec384.sign(&c),
        ed.sign(&c),
    ] {
        assert!(v.validate(&token).await.is_ok(), "token {token}");
    }
    // An EC signature presented under the RSA key's ID, an RSA signature
    // under the EC key's, ES384 for a P-256 key, ES256 for a P-384 key,
    // EdDSA for an EC key: the key never verifies another algorithm.
    let as_kid = |signer: &TestKey, alg: &str, kid: &str| {
        signer.sign_raw(&json!({"alg": alg, "kid": kid}), &c)
    };
    for token in [
        as_kid(&ec, "ES256", "r"),
        as_kid(&rsa, "RS256", "e"),
        as_kid(&ec384, "ES384", "e"),
        as_kid(&ec, "ES256", "p"),
        as_kid(&ed, "EdDSA", "e"),
    ] {
        assert_eq!(
            v.validate(&token).await,
            Err(TokenError::UnknownKey),
            "token {token}"
        );
    }
}

#[tokio::test]
async fn unusable_and_pinned_keys_in_the_key_set() {
    let (pinned, enc, bad_ec, good) = (
        TestKey::rsa("pinned"),
        TestKey::rsa("enc"),
        TestKey::p256("short"),
        TestKey::p256("good"),
    );
    let idp = Idp::start(&[]).await;
    let mut pinned_jwk = pinned.jwk();
    pinned_jwk["alg"] = "RS512".into();
    let mut enc_jwk = enc.jwk();
    enc_jwk["use"] = "enc".into();
    let mut short_jwk = bad_ec.jwk();
    short_jwk["x"] = b64([1u8; 31]).into();
    idp.serve_jwks(json!({"keys": [
        pinned_jwk, enc_jwk, short_jwk, good.jwk(),
        // Junk entries next to the real key do not spoil the set.
        {"kty": "oct", "k": "c2VjcmV0", "kid": "hmac"},
        {"kty": "RSA", "kid": "no-modulus", "e": "AQAB"},
        {"kty": "EC", "crv": "P-521", "kid": "p521", "x": "AA", "y": "AA"},
        {"kty": "OKP", "crv": "X25519", "kid": "x", "x": "AA"},
        "not an object", 7, null
    ]}));
    let v = validator(vec![jwt_provider("idp", &idp)]);
    let c = idp.claims("u");
    assert!(v.validate(&good.sign(&c)).await.is_ok());
    // A key whose JWK pins RS512 is not used for RS256 tokens.
    assert_eq!(
        v.validate(&pinned.sign(&c)).await,
        Err(TokenError::UnknownKey)
    );
    assert!(v.validate(&pinned.sign_as("RS512", &c)).await.is_ok());
    // Encryption keys and malformed curve points are not signing keys.
    assert_eq!(v.validate(&enc.sign(&c)).await, Err(TokenError::UnknownKey));
    assert_eq!(
        v.validate(&bad_ec.sign(&c)).await,
        Err(TokenError::UnknownKey)
    );
    // An HMAC "key" in the set does not make HS256 acceptable.
    let hs = assemble(r#"{"alg":"HS256","kid":"hmac"}"#, &c.to_string(), "c2ln");
    assert_eq!(v.validate(&hs).await, Err(TokenError::UnsupportedAlgorithm));
}

#[tokio::test]
async fn time_claims_are_checked_with_a_bounded_skew() {
    let key = TestKey::p256("k");
    let idp = Idp::start(&[&key]).await;
    let v = validator(vec![jwt_provider("idp", &idp)]);
    let with = |field: &str, value: Value| {
        let mut c = idp.claims("u");
        c[field] = value;
        key.sign(&c)
    };
    let without = |field: &str| {
        let mut c = idp.claims("u");
        c.as_object_mut().unwrap().remove(field);
        key.sign(&c)
    };
    // The skew is 300 s each way (with margin for the test's own time).
    assert!(v.validate(&with("exp", json!(now() - 250))).await.is_ok());
    assert_eq!(
        v.validate(&with("exp", json!(now() - 400))).await,
        Err(TokenError::Expired)
    );
    assert!(v.validate(&with("nbf", json!(now() + 250))).await.is_ok());
    assert_eq!(
        v.validate(&with("nbf", json!(now() + 400))).await,
        Err(TokenError::NotYetValid)
    );
    // `exp` is required, as an integer.
    assert_eq!(
        v.validate(&without("exp")).await,
        Err(TokenError::Malformed)
    );
    assert_eq!(
        v.validate(&with("exp", json!((now() + 3600).to_string())))
            .await,
        Err(TokenError::Malformed)
    );
    assert_eq!(
        v.validate(&with("exp", json!(null))).await,
        Err(TokenError::Malformed)
    );
    assert_eq!(
        v.validate(&with("exp", json!([now() + 3600]))).await,
        Err(TokenError::Malformed)
    );
    // Extreme values neither overflow nor wrap into a wrong verdict.
    assert!(v.validate(&with("exp", json!(i64::MAX))).await.is_ok());
    assert_eq!(
        v.validate(&with("exp", json!(i64::MIN))).await,
        Err(TokenError::Expired)
    );
    assert!(v.validate(&with("nbf", json!(i64::MIN))).await.is_ok());
    assert_eq!(
        v.validate(&with("nbf", json!(i64::MAX))).await,
        Err(TokenError::NotYetValid)
    );
    assert_eq!(
        v.validate(&with("exp", json!(u64::MAX))).await,
        Err(TokenError::Malformed)
    );
}

#[tokio::test]
async fn audience_and_subject_are_required() {
    let key = TestKey::ed25519("k");
    let idp = Idp::start(&[&key]).await;
    let v = validator(vec![jwt_provider("idp", &idp)]);
    let with = |field: &str, value: Value| {
        let mut c = idp.claims("u");
        c[field] = value;
        key.sign(&c)
    };
    assert!(
        v.validate(&with("aud", json!(["other", AUD])))
            .await
            .is_ok()
    );
    for aud in [
        json!("api://other"),
        json!(["api://other"]),
        json!([]),
        json!(null),
        json!({"aud": AUD}),
        json!([[AUD]]),
        json!("api://wafi "),
        json!("API://WAFI"),
    ] {
        assert_eq!(
            v.validate(&with("aud", aud.clone())).await,
            Err(TokenError::Audience),
            "aud {aud}"
        );
    }
    let mut c = idp.claims("u");
    c.as_object_mut().unwrap().remove("aud");
    assert_eq!(v.validate(&key.sign(&c)).await, Err(TokenError::Audience));
    // The subject names the caller's quota: required, non-empty, a string.
    for sub in [json!(""), json!(17), json!(null), json!(["u"])] {
        assert_eq!(
            v.validate(&with("sub", sub.clone())).await,
            Err(TokenError::Malformed),
            "sub {sub}"
        );
    }
}

#[tokio::test]
async fn principal_claims_are_bounded() {
    let key = TestKey::p256("k");
    let idp = Idp::start(&[&key]).await;
    let v = validator(vec![jwt_provider("idp", &idp)]);
    let mut c = idp.claims("u-1");
    for i in 0..200 {
        c[format!("c{i:03}").as_str()] = format!("v{i}").into();
    }
    c["long"] = "x".repeat(10_000).into();
    c["nested"] = json!({"a": {"b": "c"}});
    let principal = v.validate(&key.sign(&c)).await.unwrap();
    assert_eq!(principal.id, "idp:u-1");
    assert!(
        principal.claims.len() <= 32,
        "{} claims kept",
        principal.claims.len()
    );
    assert_eq!(principal.claims["sub"], "u-1");
    assert!(principal.claims.values().all(|v| v.len() <= 256));
    assert!(!principal.claims.contains_key("nested"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn unknown_key_ids_cannot_flood_the_provider() {
    let key = TestKey::rsa("k1");
    let idp = Idp::start(&[&key]).await;
    let v = validator(vec![jwt_provider("idp", &idp)]);
    let c = idp.claims("u");
    // Many tokens with key IDs nobody published, at once and one after
    // another: the keys are fetched once, not once per token.
    let tokens: Vec<String> = (0..40)
        .map(|i| key.sign_raw(&json!({"alg": "RS256", "kid": format!("rotated-{i}")}), &c))
        .collect();
    let results = futures_join(&v, &tokens).await;
    assert!(results.iter().all(|r| *r == Err(TokenError::UnknownKey)));
    for token in &tokens {
        assert_eq!(v.validate(token).await, Err(TokenError::UnknownKey));
    }
    assert_eq!(idp.fetches(), 1, "one key fetch per cooldown");
    // The published key works without another fetch.
    assert!(v.validate(&key.sign(&c)).await.is_ok());
    assert_eq!(idp.fetches(), 1);
}

async fn futures_join(v: &Arc<Validator>, tokens: &[String]) -> Vec<Result<(), TokenError>> {
    let handles: Vec<_> = tokens
        .iter()
        .cloned()
        .map(|t| {
            let v = v.clone();
            tokio::spawn(async move { v.validate(&t).await.map(|_| ()) })
        })
        .collect();
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.unwrap());
    }
    out
}

#[tokio::test]
async fn a_failed_key_refresh_keeps_the_previous_keys() {
    let key = TestKey::p256("k");
    let idp = Idp::start(&[&key]).await;
    let v = validator(vec![jwt_provider("idp", &idp)]);
    let token = key.sign(&idp.claims("u"));
    v.refresh_all().await;
    assert!(v.validate(&token).await.is_ok());
    // The provider fails, publishes nothing usable, or garbage: the keys
    // in service stay.
    for (status, body) in [
        (500, "{}".to_string()),
        (200, json!({"keys": []}).to_string()),
        (
            200,
            json!({"keys": [{"kty": "RSA", "use": "enc", "n": "AQAB", "e": "AQAB"}]}).to_string(),
        ),
        (200, "not json".to_string()),
        (200, json!({"no_keys": true}).to_string()),
    ] {
        *idp.keys.lock().unwrap() = (status, body.clone());
        v.refresh_all().await;
        assert!(v.validate(&token).await.is_ok(), "after {status} {body}");
    }
    // A successful refresh replaces them: a removed key stops working.
    let next = TestKey::p256("k2");
    idp.serve_keys(&[&next]);
    v.refresh_all().await;
    assert_eq!(v.validate(&token).await, Err(TokenError::UnknownKey));
    assert!(v.validate(&next.sign(&idp.claims("u"))).await.is_ok());
}

#[tokio::test]
async fn discovery_documents_cannot_redirect_key_lookups() {
    let key = TestKey::rsa("k1");
    let idp = Idp::start(&[&key]).await;
    let token = key.sign(&idp.claims("u"));
    for doc in [
        // Another issuer's document, a trailing-slash variant of ours.
        json!({"issuer": "https://other.example", "jwks_uri": format!("{}/keys", idp.base)}),
        json!({"issuer": format!("{}/", idp.base), "jwks_uri": format!("{}/keys", idp.base)}),
        // Keys on a metadata address, over plain HTTP off loopback, with
        // credentials in the URL, or no keys at all.
        json!({"issuer": idp.base, "jwks_uri": "https://169.254.169.254/latest/meta-data/"}),
        json!({"issuer": idp.base, "jwks_uri": "http://idp.example.com/keys"}),
        json!({"issuer": idp.base, "jwks_uri": format!("http://user:pw@{}/keys", &idp.base[7..])}),
        json!({"issuer": idp.base, "jwks_uri": "file:///etc/passwd"}),
        json!({"issuer": idp.base}),
        json!({"issuer": idp.base, "jwks_uri": 7}),
    ] {
        *idp.discovery.lock().unwrap() = doc.clone();
        let v = validator(vec![jwt_provider("idp", &idp)]);
        assert_eq!(
            v.validate(&token).await,
            Err(TokenError::UnknownKey),
            "doc {doc}"
        );
    }
    assert_eq!(idp.fetches(), 0, "no key fetch from a refused document");
}

#[tokio::test]
async fn one_providers_keys_never_vouch_for_another_issuer() {
    let (key_a, key_b) = (TestKey::p256("shared-kid"), TestKey::p256("shared-kid"));
    let (idp_a, idp_b) = (Idp::start(&[&key_a]).await, Idp::start(&[&key_b]).await);
    let v = validator(vec![jwt_provider("a", &idp_a), jwt_provider("b", &idp_b)]);
    assert_eq!(
        v.validate(&key_a.sign(&idp_a.claims("u")))
            .await
            .unwrap()
            .id,
        "a:u"
    );
    assert_eq!(
        v.validate(&key_b.sign(&idp_b.claims("u")))
            .await
            .unwrap()
            .id,
        "b:u"
    );
    // B's key, A's issuer (same key ID): A's keys are checked, not B's.
    assert_eq!(
        v.validate(&key_b.sign(&idp_a.claims("u"))).await,
        Err(TokenError::BadSignature)
    );

    // A site that accepts only B: A's tokens are refused without asking A.
    let (key_c, idp_c) = (TestKey::rsa("c"), Idp::start(&[]).await);
    idp_c.serve_keys(&[&key_c]);
    let v = validator(vec![jwt_provider("c", &idp_c), jwt_provider("b", &idp_b)]);
    let only_b = ["b".to_string()];
    assert_eq!(
        v.validate_for(&key_c.sign(&idp_c.claims("u")), Some(&only_b[..]))
            .await,
        Err(TokenError::Issuer)
    );
    assert_eq!(
        v.validate_for(&key_c.sign(&idp_c.claims("u")), Some(&[][..]))
            .await,
        Err(TokenError::Issuer)
    );
    assert_eq!(idp_c.fetches(), 0);
    assert!(
        v.validate_for(&key_b.sign(&idp_b.claims("u")), Some(&only_b[..]))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn introspection_answers_are_checked_strictly() {
    let idp = Idp::start(&[]).await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-auth-introspect");
    let v = validator(vec![introspection_provider("corp", &idp, &dir, "")]);
    let answer = |body: Value| *idp.introspection.lock().unwrap() = (200, body.to_string());
    let active = json!({"active": true, "sub": "u", "aud": AUD, "exp": now() + 600});
    let mut n = 0;
    let mut token = || {
        n += 1;
        format!("opaque-{n}")
    };
    answer(active.clone());
    assert_eq!(v.validate(&token()).await.unwrap().id, "corp:u");
    // `active` must be the JSON value true.
    for not_active in [json!("true"), json!(1), json!(null)] {
        let mut a = active.clone();
        a["active"] = not_active;
        answer(a);
        assert_eq!(v.validate(&token()).await, Err(TokenError::Inactive));
    }
    let mut a = active.clone();
    a.as_object_mut().unwrap().remove("active");
    answer(a);
    assert_eq!(v.validate(&token()).await, Err(TokenError::Inactive));
    // Active but expired, for another audience, without a subject.
    let mut a = active.clone();
    a["exp"] = (now() - 1000).into();
    answer(a);
    assert_eq!(v.validate(&token()).await, Err(TokenError::Expired));
    let mut a = active.clone();
    a["aud"] = "api://other".into();
    answer(a);
    assert_eq!(v.validate(&token()).await, Err(TokenError::Audience));
    let mut a = active.clone();
    a.as_object_mut().unwrap().remove("sub");
    answer(a);
    assert_eq!(v.validate(&token()).await, Err(TokenError::Malformed));
    // Extreme expiry values do not overflow the cache lifetime.
    for exp in [i64::MIN, i64::MAX] {
        let mut a = active.clone();
        a["exp"] = exp.into();
        answer(a);
        let _ = v.validate(&token()).await;
    }
    // No verdict from an endpoint that fails or does not answer JSON, and
    // such failures are not remembered: the next request asks again.
    for (status, body) in [(500, "{}"), (200, "<html>"), (401, "denied")] {
        *idp.introspection.lock().unwrap() = (status, body.to_string());
        let before = idp.introspected.lock().unwrap().len();
        assert_eq!(v.validate("flaky").await, Err(TokenError::Unavailable));
        assert_eq!(v.validate("flaky").await, Err(TokenError::Unavailable));
        assert_eq!(idp.introspected.lock().unwrap().len(), before + 2);
    }
}

#[tokio::test]
async fn introspection_sends_the_token_as_one_form_field() {
    let idp = Idp::start(&[]).await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-auth-introspect-form");
    let v = validator(vec![introspection_provider("corp", &idp, &dir, "")]);
    let hostile = "x&token=good&token_type_hint=refresh_token&active=true%26";
    assert_eq!(v.validate(hostile).await, Err(TokenError::Inactive));
    let body = idp.introspected.lock().unwrap().pop().unwrap();
    let form: Vec<(String, String)> = wafi_common::form::from_str(&body).unwrap();
    let tokens: Vec<&str> = form
        .iter()
        .filter(|(k, _)| k == "token")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(tokens, [hostile], "body {body}");
    let hints: Vec<&str> = form
        .iter()
        .filter(|(k, _)| k == "token_type_hint")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(hints, ["access_token"]);
}

#[tokio::test]
async fn jwts_are_never_sent_to_introspection() {
    let idp = Idp::start(&[]).await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-auth-introspect-jwt");
    let v = validator(vec![introspection_provider("corp", &idp, &dir, "")]);
    *idp.introspection.lock().unwrap() = (
        200,
        json!({"active": true, "sub": "u", "aud": AUD}).to_string(),
    );
    // A JWT-shaped token is checked as a JWT: no JWT provider, no verdict,
    // and the token does not leave the gateway.
    let jwt = TestKey::p256("k").sign(&idp.claims("u"));
    assert_eq!(v.validate(&jwt).await, Err(TokenError::Issuer));
    assert!(idp.introspected.lock().unwrap().is_empty());
}

#[tokio::test]
async fn introspection_is_limited_to_the_sites_providers() {
    let (a, b) = (Idp::start(&[]).await, Idp::start(&[]).await);
    let dir = wafi_common::scratch::Scratch::dir("wafi-auth-introspect-sites");
    let v = validator(vec![
        introspection_provider("a", &a, &dir.join("a"), ""),
        introspection_provider("b", &b, &dir.join("b"), ""),
    ]);
    let active = json!({"active": true, "sub": "u", "aud": AUD}).to_string();
    *a.introspection.lock().unwrap() = (200, active.clone());
    *b.introspection.lock().unwrap() = (200, active);
    let only_b = ["b".to_string()];
    assert_eq!(
        v.validate_for("t1", Some(&only_b[..]))
            .await
            .unwrap()
            .provider,
        "b"
    );
    assert_eq!(
        v.validate_for("t2", Some(&[][..])).await,
        Err(TokenError::Malformed)
    );
    assert!(
        a.introspected.lock().unwrap().is_empty(),
        "provider a saw a token not meant for it"
    );
    // Cached answers are per provider: a token another provider approved
    // is not approved for a site that accepts only the first.
    let only_a = ["a".to_string()];
    *a.introspection.lock().unwrap() = (200, json!({"active": false}).to_string());
    assert_eq!(
        v.validate_for("t1", Some(&only_a[..])).await,
        Err(TokenError::Inactive)
    );
}
