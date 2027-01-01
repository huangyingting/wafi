//! Who is calling: WaFi API keys (`Authorization: Bearer` or the
//! Azure-style `api-key` header) and OAuth bearer tokens (`[[oauth]]`
//! providers and the `[entra]` preset).

use std::collections::BTreeMap;
use std::sync::Arc;

use wafi_common::sha256::Sha256;
use wafi_http_types::{HeaderMap, header};

use crate::Auth;
use crate::keys::{KEY_PREFIX, KeyEntry};
use crate::oauth::{Principal, TokenError};

/// Verified caller returned by [`authenticate`].
#[derive(Clone, Debug, PartialEq)]
pub struct Authenticated {
    pub entry: Arc<KeyEntry>,
    pub scopes: Vec<String>,
    pub claims: BTreeMap<String, String>,
    pub method: wafi_core::ext::VerifiedAuthMethod,
}

impl std::ops::Deref for Authenticated {
    type Target = KeyEntry;
    fn deref(&self) -> &Self::Target {
        &self.entry
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    Missing,
    InvalidKey,
    InvalidToken(TokenError),
    /// The token could not be checked (introspection endpoint down).
    Unavailable,
}

/// The credentials a site accepts.
#[derive(Clone, Copy)]
pub struct Methods<'a> {
    pub api_keys: bool,
    /// OAuth providers by name; all when None.
    pub providers: Option<&'a [String]>,
}

impl Methods<'_> {
    pub const ALL: Methods<'static> = Methods {
        api_keys: true,
        providers: None,
    };

    fn allows_provider(&self, name: &str) -> bool {
        self.providers
            .is_none_or(|list| list.iter().any(|p| p == name))
    }
}

/// What a request proves besides its credentials, for sender-constrained
/// tokens.
#[derive(Clone, Copy, Default)]
pub struct Transport<'a> {
    /// The leaf of the client certificate the edge verified.
    pub client_cert: Option<&'a [u8]>,
}

/// Whether the request proves what the token is bound to.
fn check_binding(principal: &Principal, transport: &Transport<'_>) -> Result<(), TokenError> {
    let confirmation = &principal.confirmation;
    if let Some(expected) = &confirmation.x5t_s256 {
        let presented = transport
            .client_cert
            .map(|der| wafi_common::base64::encode_url(Sha256::digest(der)));
        if presented.as_deref() != Some(expected.as_str()) {
            return Err(TokenError::Binding);
        }
    }
    // A DPoP-bound token needs its proof (`Authorization: DPoP`).
    if confirmation.jkt.is_some() {
        return Err(TokenError::Binding);
    }
    Ok(())
}

/// Quotas and model access of an OAuth principal come from its provider.
fn principal_entry(auth: &Auth, principal: &Principal) -> Arc<KeyEntry> {
    if let Some(entry) = auth.principals.get(&principal.id) {
        return entry.clone();
    }
    let oauth = auth.oauth.as_ref().expect("oauth configured");
    let provider = oauth
        .provider(&principal.provider)
        .expect("principal of a configured provider");
    let entry = Arc::new(KeyEntry {
        id: principal.id.clone(),
        name: principal.name.clone(),
        hash: String::new(),
        enabled: true,
        models: provider.models.clone(),
        rpm: provider.rpm,
        tpm: provider.tpm,
        max_concurrency: provider.max_concurrency,
        created_at: wafi_common::util::unix_now(),
    });
    auth.principals.insert(principal.id.clone(), entry.clone());
    entry
}

/// After a web site's authentication: the credentials it checked are not
/// passed on. WaFi API keys never are (`api-key`, or a bearer token with
/// the key prefix); an OAuth token only with `forward_token`.
pub fn strip_credentials(headers: &mut HeaderMap, forward_token: bool) {
    // Only a single valid UTF-8 `api-key` header causes `authenticate()` to
    // authenticate via `api-key` instead of `Authorization`; non-UTF-8 or
    // duplicate `api-key` headers must not prevent stripping `Authorization`.
    let valid_single_api_key = {
        let mut all = headers.get_all("api-key").iter();
        matches!((all.next(), all.next()), (Some(v), None) if v.to_str().is_ok())
    };
    headers.remove("api-key");
    let mut has_any_bearer = false;
    let mut has_wafi_key_bearer = false;
    for value in headers.get_all(header::AUTHORIZATION) {
        if let Some(token) = value
            .to_str()
            .ok()
            .and_then(wafi_common::util::bearer_token)
        {
            has_any_bearer = true;
            if token.starts_with(KEY_PREFIX) {
                has_wafi_key_bearer = true;
            }
        }
    }
    let strip = has_wafi_key_bearer || (has_any_bearer && !valid_single_api_key && !forward_token);
    if strip {
        headers.remove(header::AUTHORIZATION);
    }
}

/// [`authenticate_request`] for a request that proves nothing more than its
/// headers: sender-constrained tokens are refused.
pub async fn authenticate(
    auth: &Auth,
    headers: &HeaderMap,
    methods: Methods<'_>,
) -> Result<Authenticated, AuthError> {
    authenticate_request(auth, headers, methods, Transport::default()).await
}

pub async fn authenticate_request(
    auth: &Auth,
    headers: &HeaderMap,
    methods: Methods<'_>,
    transport: Transport<'_>,
) -> Result<Authenticated, AuthError> {
    let key_auth = |entry: Arc<KeyEntry>, method: wafi_core::ext::VerifiedAuthMethod| {
        let mut claims = BTreeMap::new();
        claims.insert("sub".to_string(), entry.id.clone());
        Authenticated {
            entry,
            scopes: Vec::new(),
            claims,
            method,
        }
    };
    let mut api_keys = headers.get_all("api-key").iter();
    if let Some(raw_key) = api_keys.next() {
        // Never fall through to `Authorization` when `api-key` is present
        // (even if non-UTF-8 or duplicated), so `authenticate()` and
        // `strip_credentials()` never disagree about which header was checked.
        if !methods.api_keys || api_keys.next().is_some() {
            return Err(AuthError::InvalidKey);
        }
        let key = raw_key.to_str().map_err(|_| AuthError::InvalidKey)?;
        return auth
            .keys
            .authenticate(key.trim())
            .map(|e| key_auth(e, wafi_core::ext::VerifiedAuthMethod::ApiKeyHeader))
            .ok_or(AuthError::InvalidKey);
    }
    let mut auth_headers = headers.get_all(header::AUTHORIZATION).iter();
    let Some(first_auth) = auth_headers.next() else {
        return Err(AuthError::Missing);
    };
    // Reject duplicate `Authorization` headers to prevent smuggling an
    // unchecked second credential past `forward_token = true`.
    if auth_headers.next().is_some() {
        return Err(AuthError::InvalidKey);
    }
    let token = first_auth
        .to_str()
        .ok()
        .and_then(wafi_common::util::bearer_token)
        .ok_or(AuthError::Missing)?;
    // WaFi keys are recognisable by their prefix; any other bearer token
    // belongs to an OAuth provider.
    if token.starts_with(KEY_PREFIX) {
        if !methods.api_keys {
            return Err(AuthError::InvalidKey);
        }
        return auth
            .keys
            .authenticate(token)
            .map(|e| key_auth(e, wafi_core::ext::VerifiedAuthMethod::ApiKeyBearer))
            .ok_or(AuthError::InvalidKey);
    }
    let Some(oauth) = &auth.oauth else {
        return Err(AuthError::InvalidKey);
    };
    if methods.providers.is_some_and(|p| p.is_empty()) {
        return Err(AuthError::InvalidKey);
    }
    match oauth.validate_for(token, methods.providers).await {
        Ok(principal) if methods.allows_provider(&principal.provider) => {
            check_binding(&principal, &transport).map_err(AuthError::InvalidToken)?;
            Ok(Authenticated {
                entry: principal_entry(auth, &principal),
                scopes: principal.scopes,
                claims: principal.claims,
                method: wafi_core::ext::VerifiedAuthMethod::OAuth2Bearer,
            })
        }
        // A provider this site does not accept: as unknown.
        Ok(_) => Err(AuthError::InvalidToken(TokenError::Issuer)),
        Err(TokenError::Unavailable) => Err(AuthError::Unavailable),
        Err(e) => Err(AuthError::InvalidToken(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap()))
            .collect()
    }

    #[test]
    fn verified_credentials_stay_at_the_gateway() {
        let key = format!("Bearer {KEY_PREFIX}abc");
        let stripped = |pairs: &[(&str, &str)], forward_token: bool| {
            let mut h = headers(pairs);
            strip_credentials(&mut h, forward_token);
            h
        };
        // WaFi keys never go on, whichever header or RFC 9110 scheme casing they came in.
        assert!(stripped(&[("authorization", &key)], true).is_empty());
        assert!(stripped(&[("authorization", "BEARER sk-wafi-abc")], true).is_empty());
        assert!(stripped(&[("authorization", "bEaReR sk-wafi-abc")], true).is_empty());
        assert!(stripped(&[("api-key", "sk-wafi-abc")], true).is_empty());
        // Multi-header Authorization carrying a WaFi key in the second header must also strip.
        assert!(
            stripped(
                &[
                    ("authorization", "Basic dTpw"),
                    ("authorization", "BEARER sk-wafi-abc"),
                ],
                true,
            )
            .is_empty()
        );
        // OAuth tokens only with forward_token (including mixed-case Bearer scheme).
        assert!(stripped(&[("authorization", "Bearer eyJ")], false).is_empty());
        assert!(stripped(&[("authorization", "BEARER eyJ")], false).is_empty());
        let kept = stripped(&[("authorization", "Bearer eyJ")], true);
        assert_eq!(kept["authorization"], "Bearer eyJ");
        // A key in api-key was what was checked: Authorization is the
        // upstream's business.
        let kept = stripped(
            &[("api-key", "sk-wafi-abc"), ("authorization", "Basic dTpw")],
            false,
        );
        assert_eq!(kept.len(), 1);
        assert_eq!(kept["authorization"], "Basic dTpw");
    }
}
