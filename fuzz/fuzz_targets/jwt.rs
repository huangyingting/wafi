//! Bearer JWT checks (`wafi_auth::oauth::Validator`, with one provider's
//! keys preloaded) and the unsigned-token detector (`api::generic`).
//! Input: a mode byte, the header, a NUL, the claims, and (mode 2) a
//! signature after another NUL. Mode 0: signed with the provider's key;
//! mode 1: the signature as given; mode 2: the whole token as given.
//! No panic; only a token signed by the provider's key passes, with its
//! issuer, audience and expiry; the same token gets the same answer twice;
//! a token the validator accepts is not called unsigned.
#![no_main]

use std::sync::{Arc, OnceLock};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use libfuzzer_sys::fuzz_target;
use wafi_auth::oauth::{Provider, Validator};
use wafi_core::api::generic;
use wafi_fuzz::{block_on, split};

const ISSUER: &str = "https://issuer.example";

struct Setup {
    key: Ed25519KeyPair,
    validator: Arc<Validator>,
    jwks: String,
}

fn b64(bytes: &[u8]) -> String {
    wafi_common::base64::encode_url(bytes)
}

fn setup() -> &'static Setup {
    static SETUP: OnceLock<Setup> = OnceLock::new();
    SETUP.get_or_init(|| {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let provider = Provider {
            name: "fuzz".into(),
            issuers: vec![ISSUER.into()],
            jwks_url: Some("http://127.0.0.1:1/jwks".into()),
            introspection: None,
            audiences: vec!["api".into()],
            subject_claim: "sub".into(),
            name_claims: vec!["preferred_username".into()],
            required_scopes: vec!["read".into()],
            required_roles: vec![],
            roles_claim: "realm_access.roles".into(),
            allowed_subjects: vec![],
            required_claims: Default::default(),
            algorithms: Vec::new(),
            sender_constraint: Default::default(),
            models: None,
            rpm: 0,
            tpm: 0,
            max_concurrency: 0,
        };
        let validator = Validator::new(vec![provider], wafi_http::client::Client::new()).unwrap();
        let jwks = format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","use":"sig","x":"{}"}}]}}"#,
            b64(key.public_key().as_ref())
        );
        Setup {
            key,
            validator,
            jwks,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    let setup = setup();
    let mut signed = false;
    let token = match mode % 3 {
        2 => match std::str::from_utf8(rest) {
            Ok(token) => token.to_string(),
            Err(_) => return,
        },
        mode => {
            let (header, rest) = split(rest, 0);
            let (claims, signature) = split(rest, 0);
            let input = format!("{}.{}", b64(header), b64(claims));
            let signature = if mode == 0 {
                signed = true;
                setup.key.sign(input.as_bytes()).as_ref().to_vec()
            } else {
                signature.to_vec()
            };
            format!("{input}.{}", b64(&signature))
        }
    };

    // Loaded for each input, so that a refresh is never due (no network).
    assert_eq!(
        setup.validator.fuzz_set_keys("fuzz", setup.jwks.as_bytes()),
        1
    );
    let first = block_on(setup.validator.validate(&token));
    let second = block_on(setup.validator.validate(&token));
    assert_eq!(first, second, "the same token, two answers");
    let head = generic::check_head(
        "",
        &[("authorization".to_string(), format!("Bearer {token}"))],
        &[],
    );
    if let Ok(principal) = first {
        assert!(
            signed,
            "a token the provider's key did not sign passed: {token}"
        );
        assert!(head.is_empty(), "accepted, yet called unsigned: {token}");
        assert_eq!(principal.provider, "fuzz");
        assert!(!principal.subject.is_empty());
        let claims = token.split('.').nth(1).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&wafi_common::base64::decode_url(claims).unwrap())
                .expect("the claims the validator read are JSON");
        let now = wafi_common::util::unix_now() as i64;
        // Where serde keeps the last of duplicate names, the claim it keeps
        // must still be one the validator could have accepted.
        if let Some(exp) = claims["exp"].as_i64() {
            assert!(exp >= now - 120, "expired: {exp}");
        }
        assert!(
            principal
                .scopes
                .iter()
                .any(|s| s.split_whitespace().any(|s| s == "read"))
        );
    }
});
