//! The OpenID Connect authorization-code sign-in with PKCE that the admin
//! console (`[admin_auth]`) and sites (`[sites.auth.sso]`) share.

use std::time::{Duration, Instant};

use wafi_common::json::Value;
use wafi_common::sha256::Sha256;
use wafi_http::client::Client;
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::{HeaderValue, StatusCode, header};

/// How long a discovered document is used.
const DISCOVERY_TTL: Duration = Duration::from_secs(3600);

/// An application registered at a provider.
pub(crate) struct OidcClient {
    entra_tenant: Option<String>,
    issuer: Option<String>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    pub client_id: String,
    secret: Option<String>,
    http: Client,
    discovered: tokio::sync::Mutex<Option<(Instant, String, String)>>,
}

/// A provider's settings as configured, for [`validate`].
pub(crate) struct ProviderSettings<'a> {
    pub entra_tenant: Option<&'a str>,
    pub issuer: Option<&'a str>,
    pub authorization_endpoint: Option<&'a str>,
    pub token_endpoint: Option<&'a str>,
    pub jwks_url: Option<&'a str>,
}

impl ProviderSettings<'_> {
    /// `label` names the section in errors.
    pub fn validate(&self, label: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.entra_tenant.is_some() != self.issuer.is_some(),
            "{label}: entra_tenant or issuer, one of them"
        );
        if let Some(tenant) = self.entra_tenant {
            anyhow::ensure!(
                !tenant.is_empty()
                    && tenant
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')),
                "{label}.entra_tenant has invalid characters"
            );
        }
        for (name, url) in [
            ("issuer", self.issuer),
            ("authorization_endpoint", self.authorization_endpoint),
            ("token_endpoint", self.token_endpoint),
            ("jwks_url", self.jwks_url),
        ] {
            if let Some(url) = url {
                crate::config::validate_auth_url(url, &format!("{label}.{name}"))?;
            }
        }
        Ok(())
    }

    /// The issuers of its ID tokens, where its keys are, and the claim
    /// naming the user.
    pub fn token_facts(&self) -> (Vec<String>, Option<String>, &'static str) {
        match self.entra_tenant {
            Some(tenant) => {
                let base = entra_base(tenant);
                (
                    vec![
                        format!("{base}/v2.0"),
                        format!("https://sts.windows.net/{tenant}/"),
                    ],
                    Some(format!("{base}/discovery/v2.0/keys")),
                    "oid",
                )
            }
            None => (
                self.issuer.map(str::to_string).into_iter().collect(),
                self.jwks_url.map(str::to_string),
                "sub",
            ),
        }
    }
}

fn entra_base(tenant: &str) -> String {
    format!("https://login.microsoftonline.com/{tenant}")
}

pub(crate) fn random(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("random bytes");
    wafi_common::base64::encode_url(buf)
}

/// A `302` to `to`.
pub(crate) fn redirect(to: &str) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        response.headers_mut().insert(header::LOCATION, v);
    }
    response
}

/// One sign-in request to the provider.
pub(crate) struct Authorize<'a> {
    pub redirect_uri: &'a str,
    pub scope: &'a str,
    pub state: &'a str,
    pub verifier: &'a str,
    pub nonce: Option<&'a str>,
}

impl OidcClient {
    pub fn new(
        settings: &ProviderSettings<'_>,
        client_id: String,
        secret: Option<String>,
        http: Client,
    ) -> Self {
        Self {
            entra_tenant: settings.entra_tenant.map(str::to_string),
            issuer: settings.issuer.map(str::to_string),
            authorization_endpoint: settings.authorization_endpoint.map(str::to_string),
            token_endpoint: settings.token_endpoint.map(str::to_string),
            client_id,
            secret,
            http,
            discovered: tokio::sync::Mutex::new(None),
        }
    }

    /// The authorization and token endpoints (from discovery for a generic
    /// issuer, unless both are configured).
    pub async fn endpoints(&self) -> anyhow::Result<(String, String)> {
        if let Some(tenant) = &self.entra_tenant {
            let base = entra_base(tenant);
            return Ok((
                format!("{base}/oauth2/v2.0/authorize"),
                format!("{base}/oauth2/v2.0/token"),
            ));
        }
        if let (Some(a), Some(t)) = (&self.authorization_endpoint, &self.token_endpoint) {
            return Ok((a.clone(), t.clone()));
        }
        let mut discovered = self.discovered.lock().await;
        if let Some((at, a, t)) = discovered.as_ref()
            && at.elapsed() < DISCOVERY_TTL
        {
            return Ok((a.clone(), t.clone()));
        }
        let (a, t) = self.discover().await?;
        *discovered = Some((Instant::now(), a.clone(), t.clone()));
        Ok((a, t))
    }

    async fn discover(&self) -> anyhow::Result<(String, String)> {
        let issuer = self.issuer.as_deref().unwrap_or_default();
        let doc: Value = self
            .http
            .get(format!(
                "{}/.well-known/openid-configuration",
                issuer.trim_end_matches('/')
            ))
            .timeout(Duration::from_secs(10))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        anyhow::ensure!(
            doc.get("issuer").and_then(Value::as_str) == Some(issuer),
            "{issuer}: discovery document issuer {:?} does not match configured issuer",
            doc.get("issuer")
        );
        let field = |name: &str, configured: &Option<String>| -> anyhow::Result<String> {
            if let Some(url) = configured {
                return Ok(url.clone());
            }
            let value = doc[name]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("{issuer}: no {name}"))?;
            crate::config::validate_auth_url(value, &format!("discovered {name}"))?;
            Ok(value.to_string())
        };
        Ok((
            field("authorization_endpoint", &self.authorization_endpoint)?,
            field("token_endpoint", &self.token_endpoint)?,
        ))
    }

    /// Where to send the browser.
    pub fn authorize_url(&self, endpoint: &str, request: &Authorize<'_>) -> String {
        let challenge =
            wafi_common::base64::encode_url(Sha256::digest(request.verifier.as_bytes()));
        let mut params = vec![
            ("client_id", self.client_id.as_str()),
            ("response_type", "code"),
            ("redirect_uri", request.redirect_uri),
            ("response_mode", "query"),
            ("scope", request.scope),
            ("state", request.state),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if let Some(nonce) = request.nonce {
            params.push(("nonce", nonce));
        }
        let query = wafi_common::form::to_string(&params).unwrap_or_default();
        let joint = if endpoint.contains('?') { '&' } else { '?' };
        format!("{endpoint}{joint}{query}")
    }

    /// The code for tokens: the ID token.
    pub async fn exchange(
        &self,
        token_endpoint: &str,
        code: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> Option<String> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", self.client_id.as_str()),
            ("code_verifier", verifier),
        ];
        if let Some(secret) = &self.secret {
            form.push(("client_secret", secret.as_str()));
        }
        let body = wafi_common::form::to_string(&form).unwrap_or_default();
        let tokens: Result<Value, _> = async {
            self.http
                .post(token_endpoint)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(body)
                .timeout(Duration::from_secs(15))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await
        }
        .await;
        tokens
            .ok()
            .and_then(|t| t["id_token"].as_str().map(str::to_string))
    }
}
