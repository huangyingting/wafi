//! Browser sign-in for a site (`[sites.auth.sso]`): an OpenID Connect
//! authorization-code sign-in with PKCE, state and nonce, then a signed
//! session cookie of this site only. The upstream sees neither cookie; it
//! learns the user from the identity headers.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use wafi_common::json::Value;
use wafi_common::sha256::Sha256;
use wafi_core::App;
use wafi_core::admin_auth::{Sessions, cookie};
use wafi_core::security::audit::SecurityEvent;
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};

use crate::oauth::{Provider, Validator};
use crate::oidc::{Authorize, OidcClient, ProviderSettings, random, redirect};

/// `[sites.auth.sso]`. The site's address is `sites.auth.public_origin`; the
/// provider sends users back to it at `callback_path`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsoConfig {
    /// Microsoft Entra ID: the tenant.
    pub entra_tenant: Option<String>,
    /// Any OpenID Connect provider: its issuer (endpoints discovered under
    /// it unless given).
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_url: Option<String>,
    pub client_id: String,
    /// A confidential client's secret; PKCE alone without one.
    pub client_secret_file: Option<PathBuf>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    #[serde(default = "default_callback_path")]
    pub callback_path: String,
    /// `POST` here signs out.
    #[serde(default = "default_logout_path")]
    pub logout_path: String,
    #[serde(default = "default_session_hours")]
    pub session_hours: u64,
    /// 32 random bytes in hex that sign sessions, shared by the instances
    /// serving the site; this instance's own key when absent.
    pub session_key_file: Option<PathBuf>,
    /// When set, only these subjects may sign in.
    #[serde(default)]
    pub allowed_subjects: Vec<String>,
    /// When set, the roles claim must contain one of these.
    #[serde(default)]
    pub required_roles: Vec<String>,
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    /// Claims that must have one of the listed values.
    #[serde(default)]
    pub required_claims: BTreeMap<String, Vec<String>>,
    /// Signature algorithms accepted on ID tokens.
    pub algorithms: Option<Vec<String>>,
}

fn default_scopes() -> Vec<String> {
    ["openid", "profile", "email"].map(String::from).to_vec()
}
fn default_callback_path() -> String {
    "/.wafi/sso/callback".into()
}
fn default_logout_path() -> String {
    "/.wafi/sso/logout".into()
}
fn default_session_hours() -> u64 {
    8
}
fn default_roles_claim() -> String {
    "roles".into()
}

impl SsoConfig {
    fn settings(&self) -> ProviderSettings<'_> {
        ProviderSettings {
            entra_tenant: self.entra_tenant.as_deref(),
            issuer: self.issuer.as_deref(),
            authorization_endpoint: self.authorization_endpoint.as_deref(),
            token_endpoint: self.token_endpoint.as_deref(),
            jwks_url: self.jwks_url.as_deref(),
        }
    }

    pub(crate) fn validate(&self, label: &str) -> anyhow::Result<()> {
        self.settings().validate(label)?;
        // Part of principal IDs (`sso:<issuer>#<subject>`) and of identity
        // headers. OpenID Connect allows an issuer no query or fragment.
        anyhow::ensure!(
            self.issuer.as_deref().is_none_or(|i| i
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'#' && b != b'?')),
            "{label}.issuer must be a URL without query or fragment"
        );
        anyhow::ensure!(!self.client_id.is_empty(), "{label}.client_id is empty");
        anyhow::ensure!(
            self.scopes.iter().any(|s| s == "openid"),
            "{label}.scopes must include openid"
        );
        anyhow::ensure!(
            (1..=24 * 7).contains(&self.session_hours),
            "{label}.session_hours must be 1-168"
        );
        for path in [&self.callback_path, &self.logout_path] {
            anyhow::ensure!(
                path.len() > 1 && safe_path(path) && !path.contains(['?', '#']),
                "{label}: {path:?} must be a path below /"
            );
        }
        anyhow::ensure!(
            self.callback_path != self.logout_path,
            "{label}: callback_path and logout_path must differ"
        );
        crate::config::validate_algorithms(self.algorithms.as_deref(), label)
    }

    /// The provider as the ID token is checked.
    fn provider(&self) -> Provider {
        let (issuers, jwks_url, subject) = self.settings().token_facts();
        Provider {
            name: if self.entra_tenant.is_some() {
                "entra"
            } else {
                "sso"
            }
            .into(),
            issuers,
            jwks_url,
            introspection: None,
            audiences: vec![self.client_id.clone()],
            subject_claim: subject.into(),
            name_claims: ["preferred_username", "upn", "email", "name"]
                .map(String::from)
                .to_vec(),
            required_scopes: vec![],
            required_roles: self.required_roles.clone(),
            roles_claim: self.roles_claim.clone(),
            allowed_subjects: self.allowed_subjects.clone(),
            required_claims: self.required_claims.clone(),
            algorithms: self.algorithms.clone().unwrap_or_default(),
            sender_constraint: crate::config::SenderConstraint::Off,
            models: None,
            rpm: 0,
            tpm: 0,
            max_concurrency: 0,
        }
    }
}

/// A path on this site: never another origin's (`//host`, `/\host`), no
/// controls, spaces or backslashes.
fn safe_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= 2048
        && path
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'\\')
}

/// A signed-in user's principal ID. Two issuers' equal subjects are two
/// users; the issuer holds no `#`, so the ID reads one way.
fn principal_id(issuer: Option<&str>, subject: &str) -> String {
    match issuer {
        Some(issuer) => format!("sso:{issuer}#{subject}"),
        None => format!("entra:{subject}"),
    }
}

/// The roles that fit a session.
fn kept_roles(roles: &[String]) -> Vec<String> {
    let mut bytes = 0;
    roles
        .iter()
        .filter(|r| {
            let fits = r.len() <= MAX_CLAIM && bytes + r.len() <= MAX_ROLE_BYTES;
            if fits {
                bytes += r.len();
            }
            fits
        })
        .cloned()
        .collect()
}

/// How long a sign-in may take.
const LOGIN_SECS: u64 = 600;
/// Roles kept in a session, so its cookie stays under browsers' 4 KiB.
const MAX_ROLE_BYTES: usize = 2048;
const MAX_CLAIM: usize = 256;
/// Signed-out sessions remembered at most.
const MAX_REVOKED: usize = 100_000;

/// What the sign-in keeps between its two steps (signed cookie).
#[derive(Serialize, Deserialize)]
struct Pending {
    state: String,
    nonce: String,
    verifier: String,
    back: String,
    exp: u64,
}

#[derive(Serialize, Deserialize)]
struct Session {
    /// The configured issuer (`None` with `entra_tenant`).
    #[serde(default)]
    iss: Option<String>,
    sub: String,
    name: String,
    roles: Vec<String>,
    exp: u64,
    sid: String,
}

/// The signed-in user of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    /// `sso:<issuer>#<subject>`, or `entra:<object ID>`.
    pub id: String,
    pub subject: String,
    pub name: String,
    pub roles: Vec<String>,
}

/// One site's sign-in.
pub struct Sso {
    site: String,
    origin: String,
    config: SsoConfig,
    oidc: OidcClient,
    validator: Arc<Validator>,
    keys: Option<Sessions>,
    revoked: Mutex<HashMap<String, u64>>,
    cookie: String,
    login_cookie: String,
}

fn now() -> u64 {
    wafi_common::util::unix_now() as u64
}

fn plain(status: StatusCode, body: String) -> Response {
    let mut response = (status, body).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

impl Sso {
    pub fn new(
        app: &App,
        site: &str,
        origin: &str,
        config: SsoConfig,
    ) -> anyhow::Result<Arc<Self>> {
        let secret = config
            .client_secret_file
            .as_deref()
            .map(wafi_common::util::read_secret)
            .transpose()?;
        let keys = config
            .session_key_file
            .as_deref()
            .map(Sessions::with_key_file)
            .transpose()?;
        let validator = Validator::new(vec![config.provider()], app.client.clone())?;
        let oidc = OidcClient::new(
            &config.settings(),
            config.client_id.clone(),
            secret,
            app.client.clone(),
        );
        // `__Host-` (Secure, this host only, path /) unless on loopback HTTP.
        let prefix = if origin.starts_with("https://") {
            "__Host-"
        } else {
            ""
        };
        let tag = wafi_common::hex::encode(&Sha256::digest(site.as_bytes())[..4]);
        Ok(Arc::new(Self {
            cookie: format!("{prefix}wafi_sso_{tag}"),
            login_cookie: format!("{prefix}wafi_sso_login_{tag}"),
            site: site.to_string(),
            origin: origin.to_string(),
            config,
            oidc,
            validator,
            keys,
            revoked: Mutex::new(HashMap::new()),
        }))
    }

    pub fn spawn_tasks(&self) {
        self.validator.spawn_refresher();
    }

    fn signer<'a>(&'a self, app: &'a App) -> &'a Sessions {
        self.keys.as_ref().unwrap_or(&app.admin_sessions)
    }

    fn purpose(&self, what: &str) -> String {
        format!("{what}:{}", self.site)
    }

    fn set_cookie(&self, name: &str, value: &str, max_age: u64) -> Option<HeaderValue> {
        let secure = if name.starts_with("__Host-") {
            "; Secure"
        } else {
            ""
        };
        HeaderValue::from_str(&format!(
            "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
        ))
        .ok()
    }

    /// The answer to a request for the callback or logout path, and whether
    /// it was a failed sign-in (counted toward the caller's lockout).
    pub async fn endpoint(
        &self,
        app: &App,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Option<(Response, bool)> {
        let path = uri.path();
        if path == self.config.callback_path {
            if method != Method::GET {
                return Some((plain(StatusCode::METHOD_NOT_ALLOWED, String::new()), false));
            }
            return Some(match self.callback(app, uri, headers).await {
                Ok(response) => (response, false),
                Err((status, why)) => (
                    plain(status, format!("sign-in failed: {why}")),
                    status == StatusCode::FORBIDDEN,
                ),
            });
        }
        if path == self.config.logout_path {
            return Some((self.logout(app, method, headers), false));
        }
        None
    }

    /// Start a sign-in that returns to the request's path.
    pub async fn begin(&self, app: &App, uri: &Uri) -> Response {
        let (authorize, _) = match self.oidc.endpoints().await {
            Ok(endpoints) => endpoints,
            Err(e) => {
                tracing::warn!(site = %self.site, error = %format!("{e:#}"), "sign-in: provider unavailable");
                return plain(
                    StatusCode::BAD_GATEWAY,
                    "identity provider unavailable".into(),
                );
            }
        };
        let back = uri
            .path_and_query()
            .map(|p| p.as_str())
            .filter(|p| safe_path(p))
            .unwrap_or("/");
        let pending = Pending {
            state: random(16),
            nonce: random(16),
            verifier: random(32),
            back: back.to_string(),
            exp: now() + LOGIN_SECS,
        };
        let redirect_uri = format!("{}{}", self.origin, self.config.callback_path);
        let url = self.oidc.authorize_url(
            &authorize,
            &Authorize {
                redirect_uri: &redirect_uri,
                scope: &self.config.scopes.join(" "),
                state: &pending.state,
                verifier: &pending.verifier,
                nonce: Some(&pending.nonce),
            },
        );
        let signed = self.signer(app).sign(
            &self.purpose("sso-login"),
            &wafi_common::json::to_string(&pending).unwrap_or_default(),
        );
        let mut response = redirect(&url);
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(v) = self.set_cookie(&self.login_cookie, &signed, LOGIN_SECS) {
            headers.insert(header::SET_COOKIE, v);
        }
        response
    }

    async fn callback(
        &self,
        app: &App,
        uri: &Uri,
        request: &HeaderMap,
    ) -> Result<Response, (StatusCode, &'static str)> {
        #[derive(Deserialize)]
        struct Callback {
            code: Option<String>,
            state: Option<String>,
            error: Option<String>,
            iss: Option<String>,
        }
        let refuse = |why| (StatusCode::FORBIDDEN, why);
        let query = uri.query().unwrap_or("");
        let back: Callback = (query.len() <= 8192)
            .then(|| wafi_common::form::from_str(query).ok())
            .flatten()
            .ok_or(refuse("bad callback"))?;
        if back.error.is_some() {
            return Err(refuse("the provider refused the sign-in"));
        }
        let pending: Pending = cookie(request, &self.login_cookie)
            .and_then(|c| self.signer(app).open_signed(&self.purpose("sso-login"), c))
            .and_then(|v| wafi_common::json::from_str(&v).ok())
            .filter(|p: &Pending| p.exp > now())
            .ok_or(refuse("no sign-in in progress (cookies off, or too slow)"))?;
        let (Some(code), Some(state)) = (back.code, back.state) else {
            return Err(refuse("no code"));
        };
        if aws_lc_rs::constant_time::verify_slices_are_equal(
            state.as_bytes(),
            pending.state.as_bytes(),
        )
        .is_err()
        {
            return Err(refuse("state mismatch"));
        }
        // RFC 9207: an answer from another provider (a mix-up).
        let issuers = self.config.settings().token_facts().0;
        if back.iss.is_some_and(|iss| !issuers.contains(&iss)) {
            return Err(refuse("answer from another issuer"));
        }
        let (_, token_endpoint) = self
            .oidc
            .endpoints()
            .await
            .map_err(|_| (StatusCode::BAD_GATEWAY, "identity provider unavailable"))?;
        let redirect_uri = format!("{}{}", self.origin, self.config.callback_path);
        let id_token = self
            .oidc
            .exchange(&token_endpoint, &code, &redirect_uri, &pending.verifier)
            .await
            .ok_or(refuse("the provider returned no ID token"))?;
        let principal = self.validator.validate(&id_token).await.map_err(|e| {
            tracing::info!(site = %self.site, reason = ?e, "sign-in: ID token rejected");
            refuse("the ID token was not accepted")
        })?;
        // The signature is checked: the claims can be read.
        let claims: Value = id_token
            .split('.')
            .nth(1)
            .and_then(|p| wafi_common::base64::decode_url(p).ok())
            .and_then(|b| wafi_common::json::from_slice(&b).ok())
            .ok_or(refuse("bad ID token"))?;
        if claims.get("nonce").and_then(Value::as_str) != Some(pending.nonce.as_str()) {
            return Err(refuse("the ID token is for another sign-in"));
        }
        let azp = claims.get("azp").and_then(Value::as_str);
        let several = claims
            .get("aud")
            .and_then(Value::as_array)
            .is_some_and(|a| a.len() > 1);
        if azp.is_some_and(|a| a != self.config.client_id) || (several && azp.is_none()) {
            return Err(refuse("the ID token is for another application"));
        }
        if principal.subject.len() > MAX_CLAIM {
            return Err(refuse("subject too long"));
        }
        let ttl = self.config.session_hours * 3600;
        let session = Session {
            iss: self.config.issuer.clone(),
            sub: principal.subject.clone(),
            name: principal
                .name
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_CLAIM)
                .collect(),
            roles: kept_roles(&principal.roles),
            exp: now() + ttl,
            sid: random(16),
        };
        let value = self.signer(app).sign(
            &self.purpose("sso"),
            &wafi_common::json::to_string(&session).unwrap_or_default(),
        );
        self.audit(app, "sign_in", &session);
        let back = if safe_path(&pending.back) {
            pending.back.as_str()
        } else {
            "/"
        };
        let mut response = redirect(&format!("{}{back}", self.origin));
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        for v in [
            self.set_cookie(&self.cookie, &value, ttl),
            self.set_cookie(&self.login_cookie, "", 0),
        ]
        .into_iter()
        .flatten()
        {
            headers.append(header::SET_COOKIE, v);
        }
        Ok(response)
    }

    fn audit(&self, app: &App, action: &str, session: &Session) {
        tracing::info!(site = %self.site, user = %session.name, "{action}");
        app.security.audit.record(SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: action.into(),
            source: "sso".into(),
            operator: Some(format!("{} ({})", session.name, session.sub)),
            detail: Some(self.site.clone()),
            ..Default::default()
        });
    }

    fn session_of(&self, app: &App, headers: &HeaderMap) -> Option<Session> {
        let value = cookie(headers, &self.cookie)?;
        let session: Session = wafi_common::json::from_str(
            &self.signer(app).open_signed(&self.purpose("sso"), value)?,
        )
        .ok()?;
        if session.exp <= now()
            // A subject means something to its issuer alone.
            || session.iss != self.config.issuer
            || self
                .revoked
                .lock()
                .expect("signed-out sessions")
                .contains_key(&session.sid)
        {
            return None;
        }
        Some(session)
    }

    /// The user of the request's session, if it has a valid one.
    pub fn user(&self, app: &App, headers: &HeaderMap) -> Option<User> {
        let session = self.session_of(app, headers)?;
        Some(User {
            id: principal_id(session.iss.as_deref(), &session.sub),
            subject: session.sub,
            name: session.name,
            roles: session.roles,
        })
    }

    /// Whether a request that changes something, or opens a WebSocket, comes
    /// from another site: the session cookie must not act for it.
    pub fn cross_site(&self, method: &Method, headers: &HeaderMap) -> bool {
        let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
        if safe && !headers.contains_key(header::UPGRADE) {
            return false;
        }
        let foreign_origin = headers
            .get_all(header::ORIGIN)
            .iter()
            .any(|o| o.as_bytes() != self.origin.as_bytes());
        let foreign_site = headers
            .get("sec-fetch-site")
            .is_some_and(|s| !matches!(s.as_bytes(), b"same-origin" | b"none"));
        foreign_origin || foreign_site
    }

    fn logout(&self, app: &App, method: &Method, headers: &HeaderMap) -> Response {
        if method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "sign out with POST".into());
        }
        if self.cross_site(method, headers) {
            return plain(StatusCode::FORBIDDEN, "cross-site request".into());
        }
        if let Some(session) = self.session_of(app, headers) {
            let mut revoked = self.revoked.lock().expect("signed-out sessions");
            let now = now();
            revoked.retain(|_, exp| *exp > now);
            if revoked.len() >= MAX_REVOKED
                && let Some(soonest) = revoked
                    .iter()
                    .min_by_key(|(_, exp)| **exp)
                    .map(|(sid, _)| sid.clone())
            {
                revoked.remove(&soonest);
            }
            revoked.insert(session.sid.clone(), session.exp);
            drop(revoked);
            self.audit(app, "sign_out", &session);
        }
        let mut response = plain(StatusCode::OK, "signed out".into());
        if let Some(v) = self.set_cookie(&self.cookie, "", 0) {
            response.headers_mut().insert(header::SET_COOKIE, v);
        }
        response
    }

    /// A page load a person made, which can be sent to sign in.
    pub fn is_navigation(method: &Method, headers: &HeaderMap) -> bool {
        if !matches!(*method, Method::GET | Method::HEAD) || headers.contains_key(header::UPGRADE) {
            return false;
        }
        match headers.get("sec-fetch-mode") {
            Some(mode) => mode.as_bytes() == b"navigate",
            None => headers
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| a.contains("text/html")),
        }
    }

    /// Take the gateway's sign-in cookies out of a request, so that the
    /// upstream never holds a session.
    pub fn strip_cookies(headers: &mut HeaderMap) {
        let ours = |pair: &str| {
            let name = pair.split('=').next().unwrap_or_default().trim();
            name.strip_prefix("__Host-")
                .unwrap_or(name)
                .starts_with("wafi_sso_")
        };
        if !headers
            .get_all(header::COOKIE)
            .iter()
            .any(|v| v.as_bytes().windows(9).any(|w| w == b"wafi_sso_"))
        {
            return;
        }
        let kept: Vec<HeaderValue> = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| {
                // A value that is not text cannot be taken apart: dropped.
                let pairs: Vec<&str> = value
                    .to_str()
                    .ok()?
                    .split(';')
                    .map(str::trim)
                    .filter(|p| !p.is_empty() && !ours(p))
                    .collect();
                (!pairs.is_empty())
                    .then(|| HeaderValue::from_str(&pairs.join("; ")).ok())
                    .flatten()
            })
            .collect();
        headers.remove(header::COOKIE);
        for value in kept {
            headers.append(header::COOKIE, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_paths_on_this_site_are_returned_to() {
        for ok in ["/", "/a/b?c=d%20e", "/.wafi/x"] {
            assert!(safe_path(ok), "{ok}");
        }
        for bad in [
            "",
            "a",
            "//evil.example",
            "/\\evil.example",
            "https://evil.example/",
            "/a b",
            "/a\r\nb",
            "/é",
        ] {
            assert!(!safe_path(bad), "{bad:?}");
        }
        assert!(!safe_path(&format!("/{}", "a".repeat(2048))));
    }

    #[test]
    fn principals_of_two_issuers_differ() {
        assert_eq!(
            principal_id(Some("https://a.example"), "u#1"),
            "sso:https://a.example#u#1"
        );
        assert_ne!(
            principal_id(Some("https://a.example"), "u"),
            principal_id(Some("https://b.example"), "u")
        );
        assert_eq!(principal_id(None, "oid"), "entra:oid");
        let config = |issuer: &str| -> SsoConfig {
            toml::from_str(&format!("client_id = \"c\"\nissuer = \"{issuer}\"")).unwrap()
        };
        assert!(config("https://a.example/x").validate("sso").is_ok());
        for bad in [
            "https://a.example/#x",
            "https://a.example/?x",
            "https://a.example/ x",
        ] {
            let err = config(bad).validate("sso").unwrap_err().to_string();
            assert!(err.contains("issuer"), "{bad}: {err}");
        }
    }

    #[test]
    fn sign_in_cookies_do_not_reach_the_upstream() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; __Host-wafi_sso_ab=x; b=wafi_sso_2"),
        );
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("wafi_sso_login_ab=y"),
        );
        Sso::strip_cookies(&mut headers);
        let values: Vec<_> = headers.get_all(header::COOKIE).iter().collect();
        assert_eq!(values, ["a=1; b=wafi_sso_2"]);
    }
}
