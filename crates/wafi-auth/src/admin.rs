//! `[admin_auth]`: operators sign in to the admin API and console with an
//! identity provider — Microsoft Entra ID (`entra_tenant`) or any OpenID
//! Connect provider (`issuer`). Their role comes from a claim of their
//! token (Entra: app roles, `roles`): `WaFi.Reader`, `WaFi.Operator`,
//! `WaFi.SecurityAdmin` by default.
//!
//! - API calls: a bearer access token for this application.
//! - The console: `/admin/ui/login` starts an authorization-code sign-in with
//!   PKCE; `/admin/ui/callback` exchanges the code, checks the ID token and
//!   keeps the operator in a signed session cookie.

use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use wafi_common::future::BoxFuture;
use wafi_core::App;
use wafi_core::admin_auth::{AdminAuthenticator, COOKIE, Operator, Role};
use wafi_http::router::{IntoResponse, Query, Response, Router, State, get, post};
use wafi_http_types::{HeaderMap, HeaderValue, StatusCode, header};

use crate::oauth::{Provider, Validator};
use crate::oidc::{Authorize, OidcClient, ProviderSettings, random, redirect};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminAuthConfig {
    /// Microsoft Entra ID: the tenant (its sign-in endpoints and keys).
    pub entra_tenant: Option<String>,
    /// Any OpenID Connect provider: its issuer (endpoints discovered under
    /// it unless given).
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_url: Option<String>,
    /// The application registered for the gateway's administration.
    pub client_id: String,
    /// Its secret (a confidential client); PKCE alone without one.
    pub client_secret_file: Option<PathBuf>,
    /// Where the provider sends operators back: the admin listener's
    /// `/admin/ui/callback`, as registered (needed for the console).
    pub redirect_url: Option<String>,
    /// Token audiences accepted (default: the client ID and
    /// `api://<client ID>`).
    #[serde(default)]
    pub audiences: Vec<String>,
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    #[serde(default)]
    pub roles: RoleNames,
    #[serde(default = "default_session_hours")]
    pub session_hours: u64,
}

/// Claim values granting each role.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleNames {
    #[serde(default = "default_reader")]
    pub reader: Vec<String>,
    #[serde(default = "default_operator")]
    pub operator: Vec<String>,
    #[serde(default = "default_security_admin")]
    pub security_admin: Vec<String>,
}

impl Default for RoleNames {
    fn default() -> Self {
        Self {
            reader: default_reader(),
            operator: default_operator(),
            security_admin: default_security_admin(),
        }
    }
}

fn default_roles_claim() -> String {
    "roles".into()
}
fn default_session_hours() -> u64 {
    8
}
fn default_reader() -> Vec<String> {
    vec!["WaFi.Reader".into()]
}
fn default_operator() -> Vec<String> {
    vec!["WaFi.Operator".into()]
}
fn default_security_admin() -> Vec<String> {
    vec!["WaFi.SecurityAdmin".into()]
}

impl AdminAuthConfig {
    fn cookie_secure(&self) -> &'static str {
        let is_http_loopback = self
            .redirect_url
            .as_deref()
            .and_then(|u| wafi_http::url::Url::parse(u).ok())
            .is_some_and(|p| p.scheme() == "http");
        if is_http_loopback { "" } else { "; Secure" }
    }

    fn settings(&self) -> ProviderSettings<'_> {
        ProviderSettings {
            entra_tenant: self.entra_tenant.as_deref(),
            issuer: self.issuer.as_deref(),
            authorization_endpoint: self.authorization_endpoint.as_deref(),
            token_endpoint: self.token_endpoint.as_deref(),
            jwks_url: self.jwks_url.as_deref(),
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        self.settings().validate("admin_auth")?;
        anyhow::ensure!(!self.client_id.is_empty(), "admin_auth.client_id is empty");
        anyhow::ensure!(
            (1..=24 * 7).contains(&self.session_hours),
            "admin_auth.session_hours must be 1-168"
        );
        if let Some(url) = &self.redirect_url {
            crate::config::validate_auth_url(url, "admin_auth.redirect_url")?;
        }
        Ok(())
    }

    /// The provider as the token validator applies it.
    fn provider(&self) -> Provider {
        let (issuers, jwks_url, subject) = self.settings().token_facts();
        let audiences = if self.audiences.is_empty() {
            vec![self.client_id.clone(), format!("api://{}", self.client_id)]
        } else {
            self.audiences.clone()
        };
        Provider {
            name: if self.entra_tenant.is_some() {
                "entra"
            } else {
                "oidc"
            }
            .into(),
            issuers,
            jwks_url,
            introspection: None,
            audiences,
            subject_claim: subject.into(),
            name_claims: ["preferred_username", "upn", "email", "name", "unique_name"]
                .map(String::from)
                .to_vec(),
            required_scopes: vec![],
            required_roles: vec![],
            roles_claim: self.roles_claim.clone(),
            allowed_subjects: vec![],
            required_claims: Default::default(),
            algorithms: Vec::new(),
            sender_constraint: Default::default(),
            models: None,
            rpm: 0,
            tpm: 0,
            max_concurrency: 0,
        }
    }
}

/// The running sign-in.
pub struct AdminAuth {
    config: AdminAuthConfig,
    validator: Arc<Validator>,
    oidc: OidcClient,
    app: Arc<App>,
}

impl AdminAuth {
    pub fn new(app: Arc<App>, config: AdminAuthConfig) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        let secret = config
            .client_secret_file
            .as_deref()
            .map(wafi_common::util::read_secret)
            .transpose()?;
        let validator = Validator::new(vec![config.provider()], app.client.clone())?;
        let oidc = OidcClient::new(
            &config.settings(),
            config.client_id.clone(),
            secret,
            app.client.clone(),
        );
        Ok(Arc::new(Self {
            config,
            validator,
            oidc,
            app,
        }))
    }

    pub fn spawn_tasks(&self) {
        self.validator.spawn_refresher();
    }

    /// The highest role a token's role claim grants.
    fn role(&self, roles: &[String]) -> Option<Role> {
        let names = &self.config.roles;
        let has = |list: &[String]| list.iter().any(|r| roles.contains(r));
        if has(&names.security_admin) {
            Some(Role::SecurityAdmin)
        } else if has(&names.operator) {
            Some(Role::Operator)
        } else if has(&names.reader) {
            Some(Role::Reader)
        } else {
            None
        }
    }

    /// The operator a token is (any valid token of the provider with a role).
    pub async fn operator(&self, token: &str) -> Option<Operator> {
        let principal = self.validator.validate(token).await.ok()?;
        // The admin listener proves no sender binding.
        if !principal.confirmation.is_empty() {
            return None;
        }
        let role = self.role(&principal.roles)?;
        Some(Operator {
            id: principal.id,
            name: principal.name,
            role,
        })
    }

    fn secure(&self) -> &'static str {
        self.config.cookie_secure()
    }
}

struct Authenticator(Arc<AdminAuth>);

impl AdminAuthenticator for Authenticator {
    fn bearer<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Option<Operator>> {
        Box::pin(self.0.operator(token))
    }

    fn login_routes(&self) -> Option<Router> {
        self.0.config.redirect_url.as_ref()?;
        Some(
            Router::new()
                .route("/admin/ui/login", get(login))
                .route("/admin/ui/callback", get(callback))
                .route("/admin/ui/logout", post(logout))
                .with_state(self.0.clone()),
        )
    }
}

pub fn authenticator(auth: &Arc<AdminAuth>) -> Arc<dyn AdminAuthenticator> {
    Arc::new(Authenticator(auth.clone()))
}

/// What the sign-in keeps between its two steps (signed cookie).
#[derive(Serialize, Deserialize)]
struct Pending {
    state: String,
    verifier: String,
    exp: u64,
}

const LOGIN_COOKIE: &str = "wafi_login";

/// `GET /admin/ui/login`: off to the provider, with a state and a PKCE
/// challenge.
async fn login(State(auth): State<Arc<AdminAuth>>) -> Response {
    let (authorize, _) = match auth.oidc.endpoints().await {
        Ok(endpoints) => endpoints,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "admin sign-in: provider unavailable");
            return (StatusCode::BAD_GATEWAY, "identity provider unavailable").into_response();
        }
    };
    let pending = Pending {
        state: random(16),
        verifier: random(32),
        exp: wafi_common::util::unix_now() as u64 + 600,
    };
    let url = auth.oidc.authorize_url(
        &authorize,
        &Authorize {
            redirect_uri: auth.config.redirect_url.as_deref().unwrap_or_default(),
            scope: "openid profile email",
            state: &pending.state,
            verifier: &pending.verifier,
            nonce: None,
        },
    );
    let signed = auth.app.admin_sessions.sign(
        "login",
        &wafi_common::json::to_string(&pending).unwrap_or_default(),
    );
    let mut response = redirect(&url);
    // Lax: the provider sends the browser back with a top-level navigation.
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{LOGIN_COOKIE}={signed}; Path=/admin/ui; HttpOnly; SameSite=Lax; Max-Age=600{}",
        auth.secure()
    )) {
        response.headers_mut().insert(header::SET_COOKIE, v);
    }
    response
}

#[derive(Deserialize)]
struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// `GET /admin/ui/callback`: the code for tokens, the ID token for an
/// operator, a session.
async fn callback(
    State(auth): State<Arc<AdminAuth>>,
    headers: HeaderMap,
    Query(back): Query<Callback>,
) -> Response {
    let refuse =
        |why: &str| (StatusCode::FORBIDDEN, format!("sign-in failed: {why}")).into_response();
    if let Some(error) = back.error {
        return refuse(&error);
    }
    let pending: Option<Pending> = wafi_core::admin_auth::cookie(&headers, LOGIN_COOKIE)
        .and_then(|c| auth.app.admin_sessions.open_signed("login", c))
        .and_then(|v| wafi_common::json::from_str(&v).ok());
    let Some(pending) = pending.filter(|p| p.exp > wafi_common::util::unix_now() as u64) else {
        return refuse("no sign-in in progress (cookies off, or too slow)");
    };
    let (Some(code), Some(state)) = (back.code, back.state) else {
        return refuse("no code");
    };
    if !aws_lc_rs::constant_time::verify_slices_are_equal(
        state.as_bytes(),
        pending.state.as_bytes(),
    )
    .is_ok()
    {
        return refuse("state mismatch");
    }
    let token_endpoint = match auth.oidc.endpoints().await {
        Ok((_, token)) => token,
        Err(_) => {
            return (StatusCode::BAD_GATEWAY, "identity provider unavailable").into_response();
        }
    };
    let redirect_uri = auth.config.redirect_url.as_deref().unwrap_or_default();
    let id_token = auth
        .oidc
        .exchange(&token_endpoint, &code, redirect_uri, &pending.verifier)
        .await;
    let Some(id_token) = id_token else {
        return refuse("the provider returned no ID token");
    };
    let Some(operator) = auth.operator(&id_token).await else {
        return refuse("no valid token with a WaFi role");
    };
    tracing::info!(operator = %operator.name, role = operator.role.as_str(), "operator signed in");
    auth.app
        .security
        .audit
        .record(wafi_core::security::audit::SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: "sign_in".into(),
            source: "admin".into(),
            operator: Some(format!("{} ({})", operator.name, operator.id)),
            detail: Some(operator.role.as_str().into()),
            ..Default::default()
        });
    let session = auth
        .app
        .admin_sessions
        .issue(&operator, auth.config.session_hours * 3600);
    let mut response = redirect("/admin/ui/");
    let headers = response.headers_mut();
    for cookie in [
        format!(
            "{COOKIE}={session}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age={}{}",
            auth.config.session_hours * 3600,
            auth.secure()
        ),
        format!("{LOGIN_COOKIE}=; Path=/admin/ui; Max-Age=0"),
    ] {
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            headers.append(header::SET_COOKIE, v);
        }
    }
    response
}

/// `POST /admin/ui/logout`: the session is revoked, not just forgotten by
/// this browser.
async fn logout(State(auth): State<Arc<AdminAuth>>, headers: HeaderMap) -> Response {
    if let Some(operator) = wafi_core::admin_auth::cookie(&headers, COOKIE)
        .and_then(|c| auth.app.admin_sessions.revoke(c))
    {
        auth.app
            .security
            .audit
            .record(wafi_core::security::audit::SecurityEvent {
                ts: wafi_common::util::unix_now(),
                action: "sign_out".into(),
                source: "admin".into(),
                operator: Some(format!("{} ({})", operator.name, operator.id)),
                detail: Some(operator.role.as_str().into()),
                ..Default::default()
            });
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{COOKIE}=; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=0{}",
        auth.secure()
    )) {
        response.headers_mut().insert(header::SET_COOKIE, v);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(toml: &str) -> AdminAuthConfig {
        toml::from_str(toml).unwrap()
    }

    #[test]
    fn configurations_are_checked() {
        assert!(
            config("entra_tenant = \"t\"\nclient_id = \"c\"")
                .validate()
                .is_ok()
        );
        assert!(
            config("issuer = \"https://idp\"\nclient_id = \"c\"")
                .validate()
                .is_ok()
        );
        assert!(config("client_id = \"c\"").validate().is_err());
        assert!(
            config("entra_tenant = \"t\"\nissuer = \"https://idp\"\nclient_id = \"c\"")
                .validate()
                .is_err()
        );
        assert!(
            config("entra_tenant = \"t\"\nclient_id = \"c\"\nredirect_url = \"http://admin.example.com/cb\"")
                .validate()
                .is_err()
        );
        assert!(
            config("entra_tenant = \"t\"\nclient_id = \"c\"\nredirect_url = \"http://localhost.evil.com/cb\"")
                .validate()
                .is_err()
        );
        assert!(
            config("entra_tenant = \"bad/tenant\"\nclient_id = \"c\"")
                .validate()
                .is_err()
        );
        assert!(
            config("issuer = \"https://169.254.169.254\"\nclient_id = \"c\"")
                .validate()
                .is_err()
        );
        let entra = config("entra_tenant = \"t1\"\nclient_id = \"c1\"").provider();
        assert_eq!(
            entra.issuers[0],
            "https://login.microsoftonline.com/t1/v2.0"
        );
        assert_eq!(entra.subject_claim, "oid");
        assert_eq!(entra.audiences, ["c1", "api://c1"]);

        // Cookie defaults to `; Secure` when redirect_url is unset or https.
        assert_eq!(
            config("entra_tenant = \"t1\"\nclient_id = \"c1\"").cookie_secure(),
            "; Secure"
        );
        assert_eq!(
            config("entra_tenant = \"t1\"\nclient_id = \"c1\"\nredirect_url = \"http://127.0.0.1:8080/cb\"")
                .cookie_secure(),
            ""
        );
    }
}
