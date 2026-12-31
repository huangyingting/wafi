//! Shared by the wafi-auth integration tests: signing keys of every type
//! the validator accepts, and a fake identity provider whose answers a
//! test can change and whose requests it can count.
#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
    Ed25519KeyPair, KeyPair, RsaKeyPair,
};
use wafi_auth::config::OAuth;
use wafi_auth::oauth::{Provider, Validator};
use wafi_common::base64::encode_url as b64;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_http::router::{Router, get, post};
use wafi_http_types::StatusCode;

pub const AUD: &str = "api://wafi";

pub fn now() -> i64 {
    wafi_common::util::unix_now() as i64
}

pub enum Signer {
    Rsa(RsaKeyPair),
    P256(EcdsaKeyPair),
    P384(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

pub struct TestKey {
    kid: String,
    signer: Signer,
}

impl TestKey {
    pub fn rsa(kid: &str) -> Self {
        Self {
            kid: kid.into(),
            signer: Signer::Rsa(RsaKeyPair::generate(KeySize::Rsa2048).unwrap()),
        }
    }
    pub fn p256(kid: &str) -> Self {
        Self {
            kid: kid.into(),
            signer: Signer::P256(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()),
        }
    }
    pub fn p384(kid: &str) -> Self {
        Self {
            kid: kid.into(),
            signer: Signer::P384(EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap()),
        }
    }
    pub fn ed25519(kid: &str) -> Self {
        Self {
            kid: kid.into(),
            signer: Signer::Ed25519(Ed25519KeyPair::generate().unwrap()),
        }
    }

    /// The public key as a JWK, with `kid` and `use: sig`.
    pub fn jwk(&self) -> Value {
        let mut jwk = match &self.signer {
            Signer::Rsa(key) => {
                let public = aws_lc_rs::rsa::PublicKeyComponents::<Vec<u8>>::from(key.public_key());
                json!({"kty": "RSA", "n": b64(&public.n), "e": b64(&public.e)})
            }
            Signer::P256(key) => {
                let p = key.public_key().as_ref();
                json!({"kty": "EC", "crv": "P-256", "x": b64(&p[1..33]), "y": b64(&p[33..65])})
            }
            Signer::P384(key) => {
                let p = key.public_key().as_ref();
                json!({"kty": "EC", "crv": "P-384", "x": b64(&p[1..49]), "y": b64(&p[49..97])})
            }
            Signer::Ed25519(key) => {
                json!({"kty": "OKP", "crv": "Ed25519", "x": b64(key.public_key().as_ref())})
            }
        };
        jwk["kid"] = self.kid.clone().into();
        jwk["use"] = "sig".into();
        jwk
    }

    pub fn default_alg(&self) -> &'static str {
        match self.signer {
            Signer::Rsa(_) => "RS256",
            Signer::P256(_) => "ES256",
            Signer::P384(_) => "ES384",
            Signer::Ed25519(_) => "EdDSA",
        }
    }

    /// Sign `header.claims` with this key; the RSA padding follows `alg`
    /// (`PS*` → PSS, otherwise PKCS#1 v1.5 of the same hash).
    pub fn sign_raw(&self, header: &Value, claims: &Value) -> String {
        let input = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        let rng = SystemRandom::new();
        let sig = match &self.signer {
            Signer::Rsa(key) => {
                let padding: &'static dyn signature::RsaEncoding =
                    match header["alg"].as_str().unwrap_or_default() {
                        "PS256" => &signature::RSA_PSS_SHA256,
                        "PS384" => &signature::RSA_PSS_SHA384,
                        "PS512" => &signature::RSA_PSS_SHA512,
                        "RS384" => &signature::RSA_PKCS1_SHA384,
                        "RS512" => &signature::RSA_PKCS1_SHA512,
                        _ => &signature::RSA_PKCS1_SHA256,
                    };
                let mut sig = vec![0; key.public_modulus_len()];
                key.sign(padding, &rng, input.as_bytes(), &mut sig).unwrap();
                sig
            }
            Signer::P256(key) | Signer::P384(key) => {
                key.sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec()
            }
            Signer::Ed25519(key) => key.sign(input.as_bytes()).as_ref().to_vec(),
        };
        format!("{input}.{}", b64(sig))
    }

    pub fn sign_as(&self, alg: &str, claims: &Value) -> String {
        self.sign_raw(&json!({"typ": "JWT", "alg": alg, "kid": self.kid}), claims)
    }

    pub fn sign(&self, claims: &Value) -> String {
        self.sign_as(self.default_alg(), claims)
    }
}

/// A fake identity provider whose answers a test can change: discovery,
/// keys and introspection, counting every request.
#[derive(Clone)]
pub struct Idp {
    pub base: String,
    pub discovery: Arc<Mutex<Value>>,
    /// Status and body of `GET /keys`.
    pub keys: Arc<Mutex<(u16, String)>>,
    /// Status and body of `POST /introspect`.
    pub introspection: Arc<Mutex<(u16, String)>>,
    pub discovery_fetches: Arc<AtomicUsize>,
    pub key_fetches: Arc<AtomicUsize>,
    /// The bodies of introspection requests.
    pub introspected: Arc<Mutex<Vec<String>>>,
    /// Status and body of `POST /token` (an OpenID Connect token endpoint).
    pub token: Arc<Mutex<(u16, String)>>,
    /// The bodies of token requests.
    pub token_requests: Arc<Mutex<Vec<String>>>,
}

pub fn json_response(
    status: u16,
    body: String,
) -> (StatusCode, [(&'static str, &'static str); 1], String) {
    (
        StatusCode::from_u16(status).unwrap(),
        [("content-type", "application/json")],
        body,
    )
}

impl Idp {
    pub async fn start(keys: &[&TestKey]) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let idp = Self {
            discovery: Arc::new(Mutex::new(
                json!({"issuer": base, "jwks_uri": format!("{base}/keys")}),
            )),
            keys: Arc::new(Mutex::new((200, String::new()))),
            introspection: Arc::new(Mutex::new((200, json!({"active": false}).to_string()))),
            discovery_fetches: Arc::default(),
            key_fetches: Arc::default(),
            introspected: Arc::default(),
            token: Arc::new(Mutex::new((
                400,
                json!({"error": "invalid_grant"}).to_string(),
            ))),
            token_requests: Arc::default(),
            base,
        };
        idp.serve_keys(keys);
        let app = {
            let (d, k, i, t) = (idp.clone(), idp.clone(), idp.clone(), idp.clone());
            Router::new()
                .route(
                    "/.well-known/openid-configuration",
                    get(move || {
                        let d = d.clone();
                        async move {
                            d.discovery_fetches.fetch_add(1, Ordering::SeqCst);
                            let body = d.discovery.lock().unwrap().to_string();
                            json_response(200, body)
                        }
                    }),
                )
                .route(
                    "/keys",
                    get(move || {
                        let k = k.clone();
                        async move {
                            k.key_fetches.fetch_add(1, Ordering::SeqCst);
                            let (status, body) = k.keys.lock().unwrap().clone();
                            json_response(status, body)
                        }
                    }),
                )
                .route(
                    "/introspect",
                    post(move |body: String| {
                        let i = i.clone();
                        async move {
                            i.introspected.lock().unwrap().push(body);
                            let (status, body) = i.introspection.lock().unwrap().clone();
                            json_response(status, body)
                        }
                    }),
                )
                .route(
                    "/token",
                    post(move |body: String| {
                        let t = t.clone();
                        async move {
                            t.token_requests.lock().unwrap().push(body);
                            let (status, body) = t.token.lock().unwrap().clone();
                            json_response(status, body)
                        }
                    }),
                )
        };
        tokio::spawn(async move { wafi_http::router::serve(listener, app).await.unwrap() });
        idp
    }

    pub fn serve_keys(&self, keys: &[&TestKey]) {
        let body = json!({"keys": keys.iter().map(|k| k.jwk()).collect::<Vec<_>>()});
        *self.keys.lock().unwrap() = (200, body.to_string());
    }

    pub fn serve_jwks(&self, jwks: Value) {
        *self.keys.lock().unwrap() = (200, jwks.to_string());
    }

    pub fn fetches(&self) -> usize {
        self.key_fetches.load(Ordering::SeqCst)
    }

    pub fn claims(&self, sub: &str) -> Value {
        json!({"iss": self.base, "aud": AUD, "sub": sub, "iat": now(), "nbf": now() - 10, "exp": now() + 3600})
    }
}

pub fn provider(name: &str, extra: &str) -> Provider {
    Provider::from_config(&toml::from_str::<OAuth>(&format!("name = \"{name}\"\n{extra}")).unwrap())
}

/// A JWT provider for `idp`, keys found by discovery.
pub fn jwt_provider(name: &str, idp: &Idp) -> Provider {
    provider(
        name,
        &format!("issuer = \"{}\"\naudiences = [\"{AUD}\"]\n", idp.base),
    )
}

pub fn validator(providers: Vec<Provider>) -> Arc<Validator> {
    Validator::new(providers, wafi_http::client::Client::new()).unwrap()
}

/// `header.payload.signature` from raw parts (no signing).
pub fn assemble(header: &str, payload: &str, sig: &str) -> String {
    format!("{}.{}.{}", b64(header), b64(payload), sig)
}

/// An introspection-only provider for `idp`, its client secret in `dir`.
pub fn introspection_provider(
    name: &str,
    idp: &Idp,
    dir: &std::path::Path,
    extra: &str,
) -> Provider {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("secret"), "s3cret\n").unwrap();
    provider(
        name,
        &format!(
            "audiences = [\"{AUD}\"]\n{extra}\nintrospection = {{ url = \"{}/introspect\", client_id = \"cid\", client_secret_file = \"{}\" }}\n",
            idp.base,
            dir.join("secret").display()
        ),
    )
}
