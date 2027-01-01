//! DPoP (RFC 9449): a request proves it holds the private key its access
//! token is bound to (`cnf.jkt`), with a signed proof naming the method, the
//! URI and the token, used once.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::Deserialize;
use wafi_common::json::Value;
use wafi_common::sha256::Sha256;
use wafi_core::App;
use wafi_http::url::Url;

use crate::oauth::{ALGORITHMS, Key, b64};

/// `[dpop]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct DpopConfig {
    /// How far a proof's `iat` may be from now, either way.
    pub max_age_secs: u64,
    /// Proof IDs remembered against replay on this instance; one key may
    /// hold a quarter of them.
    pub replay_entries: usize,
}

impl Default for DpopConfig {
    fn default() -> Self {
        Self {
            max_age_secs: 60,
            replay_entries: 100_000,
        }
    }
}

impl DpopConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=600).contains(&self.max_age_secs),
            "dpop.max_age_secs must be 1-600"
        );
        anyhow::ensure!(
            (4..=10_000_000).contains(&self.replay_entries),
            "dpop.replay_entries must be 4-10000000"
        );
        Ok(())
    }
}

/// A proof is a small JWT: a public key and four short claims.
const MAX_PROOF: usize = 8 * 1024;
const MAX_JTI: usize = 256;

/// A verified proof.
#[derive(Debug, PartialEq, Eq)]
pub struct Proof {
    /// The thumbprint of the key that signed it (RFC 7638).
    pub jkt: String,
    pub jti: String,
}

/// The token of an `Authorization: DPoP <token>` header.
pub fn authorization_token(header: &str) -> Option<&str> {
    let trimmed = header.trim_start_matches([' ', '\t']);
    let (scheme, rest) = trimmed.split_once([' ', '\t'])?;
    let token = rest.trim_matches([' ', '\t']);
    (scheme.eq_ignore_ascii_case("dpop") && !token.is_empty()).then_some(token)
}

fn json_part(part: &str) -> Option<Value> {
    let bytes = wafi_common::base64::decode_url(part).ok()?;
    wafi_common::json::from_slice(&bytes).ok()
}

/// The JWK thumbprint (RFC 7638) of a public signing key.
fn thumbprint(jwk: &Value) -> Option<String> {
    let member = |name: &str| {
        jwk.get(name).and_then(Value::as_str).filter(|v| {
            !v.is_empty()
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    };
    // The required members in lexicographic order, nothing else.
    let canonical = match jwk.get("kty").and_then(Value::as_str)? {
        "RSA" => format!(
            r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
            member("e")?,
            member("n")?
        ),
        "EC" => format!(
            r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
            member("crv")?,
            member("x")?,
            member("y")?
        ),
        "OKP" => format!(
            r#"{{"crv":"{}","kty":"OKP","x":"{}"}}"#,
            member("crv")?,
            member("x")?
        ),
        _ => return None,
    };
    Some(b64_url(Sha256::digest(canonical.as_bytes())))
}

fn b64_url(bytes: impl AsRef<[u8]>) -> String {
    wafi_common::base64::encode_url(bytes)
}

/// `a` and `b` name the same resource, query and fragment aside.
fn same_resource(a: &str, b: &str) -> bool {
    let parts = |text: &str| -> Option<(String, String, u16, String)> {
        let url = Url::parse(text).ok()?;
        if !url.username().is_empty() || url.password().is_some() {
            return None;
        }
        Some((
            url.scheme().to_string(),
            url.host_str().to_ascii_lowercase(),
            url.port_or_known_default(),
            url.path().to_string(),
        ))
    };
    matches!((parts(a), parts(b)), (Some(a), Some(b)) if a == b)
}

/// Check `proof` for a `method` request to `url` carrying `access_token`, at
/// `now` (RFC 9449 §4.3). Replay and the token's `cnf` are the caller's.
pub fn verify(
    proof: &str,
    method: &str,
    url: &str,
    access_token: &str,
    max_age_secs: u64,
    now: i64,
) -> Option<Proof> {
    if proof.len() > MAX_PROOF {
        return None;
    }
    let mut parts = proof.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let header = json_part(h)?;
    if header.get("typ").and_then(Value::as_str) != Some("dpop+jwt") || header.get("crit").is_some()
    {
        return None;
    }
    let alg = header.get("alg").and_then(Value::as_str)?;
    if !ALGORITHMS.contains(&alg) {
        return None;
    }
    let jwk = header.get("jwk")?;
    // A public key only: a proof carrying private members is refused.
    if ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
        .iter()
        .any(|private| jwk.get(private).is_some())
    {
        return None;
    }
    let key = Key::from_jwk(jwk)?;
    let signature = b64(s).ok()?;
    let input = &proof.as_bytes()[..h.len() + 1 + p.len()];
    if key.verify(alg, input, &signature) != Some(true) {
        return None;
    }
    let claims = json_part(p)?;
    let claim = |name: &str| claims.get(name).and_then(Value::as_str);
    if claim("htm") != Some(method) || !same_resource(claim("htu")?, url) {
        return None;
    }
    let iat = claims.get("iat").and_then(Value::as_i64)?;
    if now.abs_diff(iat) > max_age_secs {
        return None;
    }
    if claim("ath") != Some(b64_url(Sha256::digest(access_token.as_bytes())).as_str()) {
        return None;
    }
    let jti = claim("jti").filter(|j| !j.is_empty() && j.len() <= MAX_JTI)?;
    Some(Proof {
        jkt: thumbprint(jwk)?,
        jti: jti.to_string(),
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// The proof was used before.
    Used,
    /// No room to remember it: refused rather than accepted unremembered.
    Full,
}

#[derive(Default)]
struct Seen {
    /// Proof to its expiry and key.
    proofs: HashMap<[u8; 32], (i64, [u8; 32])>,
    per_key: HashMap<[u8; 32], usize>,
    swept: i64,
}

impl Seen {
    /// Forget expired proofs, at most once a second (a full table must not
    /// cost a walk per request).
    fn sweep(&mut self, now: i64) {
        if now <= self.swept {
            return;
        }
        self.swept = now;
        let per_key = &mut self.per_key;
        self.proofs.retain(|_, (expiry, key)| {
            let live = *expiry > now;
            if !live && let Some(n) = per_key.get_mut(key) {
                *n -= 1;
                if *n == 0 {
                    per_key.remove(key);
                }
            }
            live
        });
    }
}

/// Proofs used, until they could no longer be accepted.
pub struct ReplayCache {
    config: DpopConfig,
    seen: Mutex<Seen>,
}

impl ReplayCache {
    pub fn new(config: DpopConfig) -> Self {
        Self {
            config,
            seen: Mutex::new(Seen::default()),
        }
    }

    pub fn max_age_secs(&self) -> u64 {
        self.config.max_age_secs
    }

    /// Seconds a proof must be remembered: its `iat` may be this far in the
    /// past or future.
    fn lifetime(&self) -> u64 {
        2 * self.config.max_age_secs + 1
    }

    fn record_local(&self, proof: &[u8; 32], key: [u8; 32], now: i64) -> Result<(), ReplayError> {
        let per_key_cap = (self.config.replay_entries / 4).max(1);
        let mut seen = self.seen.lock().expect("proofs");
        if seen.proofs.len() >= self.config.replay_entries
            || seen.per_key.get(&key).is_some_and(|n| *n >= per_key_cap)
        {
            seen.sweep(now);
        }
        match seen.proofs.get(proof) {
            Some((expiry, _)) if *expiry > now => return Err(ReplayError::Used),
            _ => {}
        }
        if seen.proofs.len() >= self.config.replay_entries
            || seen.per_key.get(&key).is_some_and(|n| *n >= per_key_cap)
        {
            return Err(ReplayError::Full);
        }
        let expiry = now.saturating_add_unsigned(self.lifetime());
        if seen.proofs.insert(*proof, (expiry, key)).is_none() {
            *seen.per_key.entry(key).or_default() += 1;
        }
        Ok(())
    }

    /// Use `proof` once: remembered here, and in Redis for the other
    /// instances when configured (here alone while it fails).
    pub async fn record(&self, app: &App, proof: &Proof) -> Result<(), ReplayError> {
        let key = Sha256::digest(proof.jkt.as_bytes());
        let id = Sha256::digest(format!("{}.{}", proof.jkt, proof.jti).as_bytes());
        self.record_local(&id, key, wafi_common::util::unix_now() as i64)?;
        let Some(shared) = &app.security.state.shared else {
            return Ok(());
        };
        let name = shared.key_for(&format!("dpop:{}", wafi_common::hex::encode(id)));
        let ttl = (self.lifetime() * 1000).to_string();
        let stored = wafi_core::security::shared::attempt(shared, "dpop", async {
            let conn = shared.conn().await?;
            conn.cmd(&[b"SET", name.as_bytes(), b"1", b"NX", b"PX", ttl.as_bytes()])
                .await
        })
        .await;
        match stored {
            Some(wafi_core::redis::Value::Nil) => Err(ReplayError::Used),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use wafi_common::json;
    use wafi_core::jws::SigningKey;

    use super::*;

    const URL: &str = "https://api.example.com/v1/items";
    const TOKEN: &str = "the.access.token";

    fn claims(now: i64) -> Value {
        json!({"htm": "POST", "htu": URL, "iat": now, "jti": "one",
               "ath": b64_url(Sha256::digest(TOKEN.as_bytes()))})
    }

    fn proof(key: &SigningKey, claims: &Value) -> String {
        let header = json!({"typ": "dpop+jwt", "jwk": key.public_jwk().unwrap()});
        key.sign("ES256", header, claims).unwrap()
    }

    #[test]
    fn the_rfc_7638_thumbprint() {
        let jwk = json!({"kty": "RSA", "e": "AQAB", "alg": "RS256", "kid": "2011-04-29",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"});
        assert_eq!(
            thumbprint(&jwk).unwrap(),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[test]
    fn a_proof_is_for_one_method_uri_token_and_time() {
        let key = SigningKey::generate_p256().unwrap();
        let now = 1_800_000_000;
        let check = |proof: &str| verify(proof, "POST", URL, TOKEN, 60, now);
        let ok = check(&proof(&key, &claims(now))).unwrap();
        assert_eq!(ok.jti, "one");
        assert_eq!(ok.jkt, thumbprint(&key.public_jwk().unwrap()).unwrap());
        // Query and fragment aside, scheme and host case and the default
        // port do not matter.
        for htu in [
            "HTTPS://API.Example.com:443/v1/items",
            "https://api.example.com/v1/items?a=1#b",
        ] {
            let mut c = claims(now);
            c["htu"] = htu.into();
            assert!(check(&proof(&key, &c)).is_some(), "{htu}");
        }
        for (name, value) in [
            ("htm", json!("GET")),
            ("htm", json!("post")),
            ("htu", json!("http://api.example.com/v1/items")),
            ("htu", json!("https://api.example.com:8443/v1/items")),
            ("htu", json!("https://api.example.com/v1/other")),
            ("htu", json!("https://user@api.example.com/v1/items")),
            ("htu", json!("/v1/items")),
            ("iat", json!(now - 61)),
            ("iat", json!(now + 61)),
            ("iat", json!("now")),
            ("ath", json!(b64_url(Sha256::digest(b"another")))),
            ("jti", json!("")),
            ("jti", json!("x".repeat(MAX_JTI + 1))),
        ] {
            let mut c = claims(now);
            c[name] = value.clone();
            assert_eq!(check(&proof(&key, &c)), None, "{name} = {value}");
        }
        for name in ["htm", "htu", "iat", "ath", "jti"] {
            let mut c = claims(now);
            c.as_object_mut().unwrap().remove(name);
            assert_eq!(check(&proof(&key, &c)), None, "without {name}");
        }
    }

    #[test]
    fn forged_proofs_are_refused() {
        let key = SigningKey::generate_p256().unwrap();
        let other = SigningKey::generate_p256().unwrap();
        let now = 1_800_000_000;
        let check = |proof: &str| verify(proof, "POST", URL, TOKEN, 60, now);
        let sign =
            |key: &SigningKey, header: Value| key.sign("ES256", header, &claims(now)).unwrap();
        let jwk = key.public_jwk().unwrap();
        // Signed by a key other than the one it carries.
        assert_eq!(
            check(&sign(
                &other,
                json!({"typ": "dpop+jwt", "jwk": jwk.clone()})
            )),
            None
        );
        // Another token type, no key, a private key, an unknown extension.
        let mut private = jwk.clone();
        private["d"] = "c2VjcmV0".into();
        for header in [
            json!({"typ": "JWT", "jwk": jwk.clone()}),
            json!({"jwk": jwk.clone()}),
            json!({"typ": "dpop+jwt"}),
            json!({"typ": "dpop+jwt", "jwk": private}),
            json!({"typ": "dpop+jwt", "jwk": jwk.clone(), "crit": ["x"]}),
        ] {
            assert_eq!(check(&sign(&key, header.clone())), None, "{header}");
        }
        let token = proof(&key, &claims(now));
        let (input, _) = token.rsplit_once('.').unwrap();
        assert_eq!(check(input), None);
        assert_eq!(check(&format!("{input}.")), None);
        let none = format!(
            "{}.{}.",
            b64_url(json!({"typ": "dpop+jwt", "alg": "none", "jwk": jwk}).to_string()),
            b64_url(claims(now).to_string())
        );
        assert_eq!(check(&none), None);
        assert_eq!(check(&"a".repeat(MAX_PROOF + 1)), None);
    }

    #[test]
    fn proofs_are_used_once_and_the_memory_is_bounded() {
        let cache = ReplayCache::new(DpopConfig {
            max_age_secs: 10,
            replay_entries: 8,
        });
        let id = |n: u8| [n; 32];
        let (a, b) = (id(100), id(101));
        assert_eq!(cache.record_local(&id(1), a, 1000), Ok(()));
        assert_eq!(cache.record_local(&id(1), a, 1020), Err(ReplayError::Used));
        // One key holds a quarter: the third waits.
        assert_eq!(cache.record_local(&id(2), a, 1000), Ok(()));
        assert_eq!(cache.record_local(&id(3), a, 1000), Err(ReplayError::Full));
        assert_eq!(cache.record_local(&id(3), b, 1000), Ok(()));
        // Room again once they expire.
        assert_eq!(cache.record_local(&id(4), a, 1022), Ok(()));
        assert_eq!(cache.record_local(&id(1), a, 1023), Ok(()));
    }
}
