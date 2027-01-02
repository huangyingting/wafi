//! Authentication for the WaFi Gateway core: WaFi API keys and OAuth 2.0
//! / OpenID Connect bearer tokens (JWTs verified against the provider's
//! keys, opaque tokens by introspection, the Entra ID preset), with lockout
//! of addresses that keep failing.
//!
//! It authenticates every request to a site whose kind requires it (the LLM
//! API) and to proxy or static sites with `[sites.auth]`, before the WAF
//! sees them. The principal goes to the site as a request extension
//! ([`wafi_core::ext::Principal`], its data an [`keys::KeyEntry`] with the
//! caller's quotas), and to upstreams of web sites in `X-WaFi-Principal`.

#![forbid(unsafe_code)]

pub mod admin;
pub mod authenticate;
pub mod config;
pub mod dpop;
pub mod keys;
pub mod lockout;
pub mod oauth;
mod oidc;
pub mod sso;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, ensure};
use wafi_common::cli::{Arg, Command, Matches};
use wafi_common::future::BoxFuture;
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::{
    AuthDenial, AuthOutcome, Authenticator, Category, Extension, Module, PRINCIPAL_HEADER,
    PRINCIPAL_NAME_HEADER, Principal, VerifiedAuthMethod,
};
use wafi_core::scope::ScopeKey;
use wafi_core::security::RequestContext;
use wafi_core::security::policy::Policy;
use wafi_core::sites::Site;
use wafi_http::router::{IntoResponse, Request, Response, Router, State, post};
use wafi_http_types::{HeaderValue, StatusCode};

use crate::authenticate::{AuthError, Methods, Transport};
use crate::config::{AuthConfig, CONFIG_KEYS, SiteAuth};
use crate::keys::{KeyEntry, KeyFile, KeyStore, new_key};
use crate::lockout::AuthLockoutTracker;
use crate::sso::{Sso, User};

/// The module, for a product's list.
pub static MODULE: AuthModule = AuthModule;

pub struct AuthModule;

impl Module for AuthModule {
    fn name(&self) -> &'static str {
        "auth"
    }

    fn config_keys(&self) -> &'static [&'static str] {
        CONFIG_KEYS
    }

    fn site_keys(&self) -> &'static [&'static str] {
        &["auth"]
    }

    fn validate(&self, config: &Config) -> anyhow::Result<()> {
        let auth: AuthConfig = config.section(CONFIG_KEYS)?;
        auth.validate()?;
        for site in &config.sites {
            if let Some(site_auth) = config.site_section::<SiteAuth>(site, "auth")? {
                ensure!(
                    site.kind.is_web(),
                    "site {}: [sites.auth] is for proxy and static sites ({} sites always authenticate)",
                    site.name,
                    site.kind
                );
                site_auth.validate(&auth, &site.name)?;
                let paths: Vec<&str> = site.routes.iter().map(|r| r.path.as_str()).collect();
                site_auth.validate_routes(&site.name, &paths)?;
            }
        }
        Ok(())
    }

    fn check(&self, config: &Config, _policy: &Policy) -> anyhow::Result<Vec<String>> {
        let auth: AuthConfig = config.section(CONFIG_KEYS)?;
        let mut lines = Vec::new();
        if let Some(entra) = &auth.entra {
            lines.push(format!(
                "entra: tenants {}; audiences {}",
                entra.tenants.join(", "),
                entra.audiences.join(", ")
            ));
        }
        lines.extend(auth.oauth.iter().filter_map(|o| name_warning(&o.name)));
        for o in &auth.oauth {
            let tokens = match (&o.issuer, &o.introspection) {
                (Some(issuer), Some(i)) => {
                    format!("JWTs from {issuer}, opaque tokens via {}", i.url)
                }
                (Some(issuer), None) => format!("JWTs from {issuer}"),
                (None, Some(i)) => format!("opaque tokens via {}", i.url),
                (None, None) => String::new(),
            };
            let algorithms = match &o.algorithms {
                Some(list) => format!("; algorithms {}", list.join(", ")),
                None => String::new(),
            };
            lines.push(format!(
                "oauth {}: {tokens}; audiences {}{algorithms}",
                o.name,
                o.audiences.join(", ")
            ));
        }
        if let Some(file) = &auth.keys_file {
            let keys = KeyFile::read(file)?;
            lines.push(format!(
                "api keys: {} enabled",
                keys.keys.iter().filter(|k| k.enabled).count()
            ));
        }
        for site in &config.sites {
            let site_auth = config.site_section::<SiteAuth>(site, "auth")?;
            lines.extend(unprefixed_warning(&auth, site, site_auth.as_ref()));
            let Some(site_auth) = site_auth else {
                continue;
            };
            let Some(sso) = &site_auth.sso else { continue };
            for file in sso.client_secret_file.iter().chain(&sso.session_key_file) {
                wafi_common::util::read_secret(file)?;
            }
            lines.push(format!(
                "sso for site {}: {} (callback {}{})",
                site.name,
                sso.issuer
                    .as_deref()
                    .or(sso.entra_tenant.as_deref())
                    .unwrap_or_default(),
                site_auth.public_origin.as_deref().unwrap_or_default(),
                sso.callback_path
            ));
        }
        Ok(lines)
    }

    fn start(&self, app: &Arc<App>) -> anyhow::Result<Arc<dyn Extension>> {
        let config: AuthConfig = app.config.section(CONFIG_KEYS)?;
        let keys = match &config.keys_file {
            Some(path) => KeyStore::open(path.clone())?,
            None => KeyStore::from_entries(Vec::new()),
        };
        let mut sites = HashMap::new();
        for site in &app.config.sites {
            if let Some(site_auth) = app.config.site_section::<SiteAuth>(site, "auth")? {
                sites.insert(site.name.clone(), site_auth);
            }
        }
        Ok(Auth::new(app.clone(), config, keys, sites)?)
    }

    fn command(&self) -> Option<Command> {
        let id = || Arg::positional("id").required();
        Some(
            Command::new("keys")
                .about("Manage API keys in the keys file (the running gateway reloads it)")
                .arg(Arg::option("file").default("/var/lib/wafi/gateway/keys.json"))
                .subcommand(
                    Command::new("create")
                        .about("Create a key and print its secret once")
                        .arg(Arg::option("name").required())
                        .arg(Arg::option("rpm").default("600"))
                        .arg(Arg::option("tpm").default("1000000"))
                        .arg(Arg::option("max-concurrency").default("32"))
                        .arg(
                            Arg::option("models")
                                .delimiter(',')
                                .help("Comma-separated model allow-list; omit for all models"),
                        ),
                )
                .subcommand(Command::new("list"))
                .subcommand(Command::new("revoke").arg(id()))
                .subcommand(Command::new("enable").arg(id())),
        )
    }

    fn run_command<'a>(&'a self, matches: &'a Matches) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move { keys_command(matches) })
    }
}

/// The `check` line for a provider whose principal IDs (`<name>:<subject>`)
/// start like those of another kind of caller, which rules naming a principal
/// would not tell apart.
fn name_warning(name: &str) -> Option<String> {
    let callers = match name {
        "fwd" => "callers named by forward_auth",
        "cert" => "client certificates",
        "sso" => "browser sign-ins",
        _ => return None,
    };
    Some(format!(
        "warning: oauth {name}: its principal IDs start with \"{name}:\", as those of {callers} \
         do; give the provider another name"
    ))
}

/// The `check` line for a site where an opaque token may be sent to more than
/// the provider that issued it: it accepts several introspecting providers
/// and one has no `token_prefix`.
fn unprefixed_warning(
    auth: &AuthConfig,
    site: &wafi_core::config::Site,
    site_auth: Option<&SiteAuth>,
) -> Option<String> {
    // Routes of a kind a module adds (the LLM API) take every provider.
    let any = !site.kind.is_web()
        || site
            .routes
            .iter()
            .any(|r| !wafi_core::config::SiteKind::new(r.kind_in(site.kind.resolved())).is_web());
    let accepted = |name: &String| {
        any || site_auth.is_some_and(|s| s.oauth.as_ref().is_none_or(|list| list.contains(name)))
    };
    let introspecting: Vec<_> = auth
        .oauth
        .iter()
        .filter(|o| o.introspection.is_some() && accepted(&o.name))
        .collect();
    if introspecting.len() < 2 {
        return None;
    }
    let bare: Vec<&str> = introspecting
        .iter()
        .filter(|o| o.token_prefix().is_none())
        .map(|o| o.name.as_str())
        .collect();
    (!bare.is_empty()).then(|| {
        format!(
            "warning: site {}: oauth {} has no introspection.token_prefix, so an opaque token of \
             another provider is sent to it too",
            site.name,
            bare.join(", ")
        )
    })
}

/// The running extension.
pub struct Auth {
    pub config: AuthConfig,
    pub keys: Arc<KeyStore>,
    /// OAuth providers (including the Entra preset), when any.
    pub oauth: Option<Arc<oauth::Validator>>,
    pub lockout: AuthLockoutTracker,
    /// `[sites.auth]` by site name.
    sites: HashMap<String, SiteAuth>,
    /// `[sites.auth.sso]` by site name.
    sso: HashMap<String, Arc<Sso>>,
    /// DPoP proofs used.
    pub(crate) proofs: dpop::ReplayCache,
    pub(crate) app: Arc<App>,
    /// `[admin_auth]`.
    pub admin: Option<Arc<admin::AdminAuth>>,
    me: std::sync::Weak<Auth>,
}

impl Auth {
    pub fn new(
        app: Arc<App>,
        config: AuthConfig,
        keys: Arc<KeyStore>,
        sites: HashMap<String, SiteAuth>,
    ) -> anyhow::Result<Arc<Self>> {
        let providers: Vec<oauth::Provider> = config
            .entra
            .iter()
            .map(oauth::Provider::entra)
            .chain(config.oauth.iter().map(oauth::Provider::from_config))
            .collect();
        let oauth = if providers.is_empty() {
            None
        } else {
            Some(oauth::Validator::new(providers, app.client.clone())?)
        };
        let admin = config
            .admin_auth
            .clone()
            .map(|c| admin::AdminAuth::new(app.clone(), c))
            .transpose()?;
        let mut sso = HashMap::new();
        for (name, site) in &sites {
            if let Some(config) = &site.sso {
                let origin = site.public_origin.as_deref().unwrap_or_default();
                let signin = Sso::new(&app, name, origin, config.clone())
                    .with_context(|| format!("site {name}: auth.sso"))?;
                sso.insert(name.clone(), signin);
            }
        }
        Ok(Arc::new_cyclic(|me| Self {
            sso,
            proofs: dpop::ReplayCache::new(config.dpop.clone()),
            app: app.clone(),
            admin,
            lockout: AuthLockoutTracker::new(config.auth_lockout.clone()),
            config,
            keys,
            oauth,
            sites,
            me: me.clone(),
        }))
    }
}

/// The quotas of an authenticated caller.
pub fn key_entry(principal: &Principal) -> Option<Arc<KeyEntry>> {
    principal.data.clone().downcast::<KeyEntry>().ok()
}

impl Extension for Auth {
    fn name(&self) -> &'static str {
        "auth"
    }

    fn authenticator(&self) -> Option<Arc<dyn Authenticator>> {
        Some(Arc::new(Authenticate(self.self_arc())))
    }

    fn admin_authenticator(&self) -> Option<Arc<dyn wafi_core::admin_auth::AdminAuthenticator>> {
        self.admin.as_ref().map(admin::authenticator)
    }

    fn admin_routes(&self) -> Option<Router> {
        Some(
            Router::new()
                .route("/admin/v1/keys/reload", post(reload_keys))
                .with_state(self.self_arc()),
        )
    }

    fn spawn_tasks(&self) {
        if self.config.keys_file.is_some() {
            self.keys.spawn_watcher();
        }
        if let Some(oauth) = &self.oauth {
            oauth.spawn_refresher();
        }
        if let Some(admin) = &self.admin {
            admin.spawn_tasks();
        }
        for sso in self.sso.values() {
            sso.spawn_tasks();
        }
        let this = self.self_arc();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                this.lockout.sweep();
            }
        });
    }
}

impl Auth {
    /// Itself, as created by [`Auth::new`].
    fn self_arc(&self) -> Arc<Self> {
        self.me.upgrade().expect("held by the gateway")
    }
}

async fn reload_keys(State(auth): State<Arc<Auth>>) -> Response {
    match auth.keys.reload() {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

struct Authenticate(Arc<Auth>);

impl Authenticator for Authenticate {
    fn covers(&self, site: &Site) -> bool {
        self.0.sites.contains_key(&site.name)
    }

    fn authenticate<'a>(
        &'a self,
        site: &'a Site,
        required: bool,
        ctx: &'a RequestContext,
        req: &'a mut Request,
    ) -> BoxFuture<'a, AuthOutcome> {
        Box::pin(async move {
            let auth = &self.0;
            // A route whose kind requires a principal (the LLM API) takes any
            // method; the site's settings are for its other requests.
            let site_auth = auth.sites.get(&site.name).filter(|_| !required);
            let sso = site_auth.and_then(|_| auth.sso.get(&site.name));
            // What the resolved route asks beyond the site, whatever else
            // applies to it.
            let rule = auth.sites.get(&site.name).and_then(|s| {
                let scope = req.extensions().get::<ScopeKey>()?;
                s.routes.get(scope.route.as_deref()?)
            });
            if let Some(sso) = sso
                && !auth.lockout.is_blocked(ctx.ip)
                && let Some((response, failed)) = sso
                    .endpoint(&auth.app, req.method(), req.uri(), req.headers())
                    .await
            {
                if failed && auth.lockout.record_failure(ctx.ip) {
                    tracing::warn!(ip = %ctx.ip, "client blocked after repeated authentication failures");
                }
                return AuthOutcome::Respond(Box::new(response));
            }
            let methods = match site_auth {
                Some(s) => {
                    if wafi_core::paths::under_any(&s.exclude_paths, req.uri().path()) {
                        if sso.is_some() {
                            Sso::strip_cookies(req.headers_mut());
                        }
                        return AuthOutcome::Skip;
                    }
                    Methods {
                        api_keys: s.api_keys,
                        providers: s.oauth.as_deref(),
                    }
                }
                None if required => Methods::ALL,
                None => return AuthOutcome::Skip,
            };
            let methods = match rule {
                Some(rule) => Methods {
                    api_keys: methods.api_keys && rule.api_keys != Some(false),
                    providers: rule.oauth.as_deref().or(methods.providers),
                },
                None => methods,
            };
            let ip = ctx.ip;
            if auth.lockout.is_blocked(ip) {
                return AuthOutcome::Deny(AuthDenial {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    category: Category::RateLimited,
                    code: "auth_lockout",
                    message: "too many failed authentication attempts; try again later",
                    retry_after: Some(auth.config.auth_lockout.block_secs),
                    strike: false,
                });
            }
            // Header credentials are what is checked when present; else the
            // sign-in session.
            if let Some(sso) = sso
                && !has_credentials(req.headers(), methods, auth.oauth.is_some())
            {
                if rule.is_some_and(|r| r.sso == Some(false)) {
                    return AuthOutcome::Deny(AuthDenial {
                        status: StatusCode::UNAUTHORIZED,
                        category: Category::Unauthenticated,
                        code: "credentials_required",
                        message: "this path does not accept the sign-in session",
                        retry_after: None,
                        strike: false,
                    });
                }
                return match auth.session(site_auth, sso, req).await {
                    AuthOutcome::Allow(principal)
                        if rule
                            .is_some_and(|r| !r.permits(&principal.scopes, &principal.scopes)) =>
                    {
                        forbidden()
                    }
                    outcome => outcome,
                };
            }
            if sso.is_some() {
                Sso::strip_cookies(req.headers_mut());
            }
            let tls = req
                .extensions()
                .get::<Arc<wafi_core::edge::TlsInfo>>()
                .cloned();
            let method = req.method().clone();
            let origin = auth
                .sites
                .get(&site.name)
                .and_then(|s| s.public_origin.as_deref());
            let url = request_url(&auth.app, req, origin);
            let transport = Transport {
                client_cert: tls
                    .as_deref()
                    .and_then(|t| t.client_cert.as_ref())
                    .and_then(|c| c.chain.first())
                    .map(|der| &der[..]),
                method: method.as_str(),
                url: url.as_deref(),
            };
            match authenticate::authenticate_request(auth, req.headers(), methods, transport).await
            {
                Ok(verified) => {
                    if rule.is_some_and(|r| !r.permits(&verified.scopes, &verified.roles)) {
                        return forbidden();
                    }
                    let entry = verified.entry;
                    if let Some(s) = site_auth {
                        authenticate::strip_credentials(req.headers_mut(), s.forward_token);
                    }
                    if site_auth.is_some_and(|s| s.identity_headers) {
                        set_identity(req.headers_mut(), &entry);
                    }
                    AuthOutcome::Allow(Principal {
                        id: entry.id.clone(),
                        name: entry.name.clone(),
                        scopes: verified.scopes,
                        claims: verified.claims,
                        auth_method: Some(verified.method),
                        data: entry,
                    })
                }
                // Not the caller's failure: no lockout.
                Err(AuthError::Unavailable) => AuthOutcome::Deny(AuthDenial {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    category: Category::Unavailable,
                    code: "auth_unavailable",
                    message: "the access token could not be checked; try again later",
                    retry_after: None,
                    strike: false,
                }),
                Err(error) => {
                    if auth.lockout.record_failure(ip) {
                        tracing::warn!(%ip, "client blocked after repeated authentication failures");
                    }
                    let (code, message) = match &error {
                        AuthError::InvalidToken(reason) => {
                            tracing::info!(%ip, ?reason, "access token rejected");
                            ("invalid_token", "invalid or unauthorized access token")
                        }
                        _ => ("invalid_api_key", "invalid API key"),
                    };
                    AuthOutcome::Deny(AuthDenial {
                        status: StatusCode::UNAUTHORIZED,
                        category: Category::Unauthenticated,
                        code,
                        message,
                        retry_after: None,
                        strike: true,
                    })
                }
            }
        })
    }
}

/// The refusal of a caller who lacks what the route requires: not a failed
/// authentication, so no lockout.
fn forbidden() -> AuthOutcome {
    AuthOutcome::Deny(AuthDenial {
        status: StatusCode::FORBIDDEN,
        category: Category::Blocked,
        code: "insufficient_permissions",
        message: "the caller lacks a scope or role this path requires",
        retry_after: None,
        strike: false,
    })
}

/// The request's URL without query, as the client addressed it: what a DPoP
/// proof names. The scheme is the edge's, or a terminator's
/// `X-Forwarded-Proto`.
fn request_url(app: &App, req: &Request, origin: Option<&str>) -> Option<String> {
    let path = req.uri().path();
    if let Some(origin) = origin {
        return Some(format!("{origin}{path}"));
    }
    let secure = app.config.tls.is_some()
        || req
            .headers()
            .get("x-forwarded-proto")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"));
    let host = match req.headers().get(wafi_http_types::header::HOST) {
        Some(host) => host.to_str().ok()?,
        None => req.uri().authority()?.as_str(),
    };
    let scheme = if secure { "https" } else { "http" };
    Some(format!("{scheme}://{host}{path}"))
}

/// Whether the request carries a credential this site checks.
fn has_credentials(
    headers: &wafi_http_types::HeaderMap,
    methods: Methods<'_>,
    oauth: bool,
) -> bool {
    let tokens = oauth && methods.providers.is_none_or(|p| !p.is_empty());
    (methods.api_keys && headers.contains_key("api-key"))
        || ((methods.api_keys || tokens)
            && headers
                .get_all(wafi_http_types::header::AUTHORIZATION)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| {
                    wafi_common::util::bearer_token(v)
                        .or_else(|| dpop::authorization_token(v))
                        .is_some()
                }))
}

impl Auth {
    /// A request of a signed-in browser, or one to be signed in.
    async fn session(
        &self,
        site_auth: Option<&SiteAuth>,
        sso: &Sso,
        req: &mut Request,
    ) -> AuthOutcome {
        let deny = |status, code, message| {
            AuthOutcome::Deny(AuthDenial {
                status,
                category: Category::Unauthenticated,
                code,
                message,
                retry_after: None,
                strike: false,
            })
        };
        let Some(user) = sso.user(&self.app, req.headers()) else {
            if Sso::is_navigation(req.method(), req.headers()) {
                let response = sso.begin(&self.app, req.uri()).await;
                return AuthOutcome::Respond(Box::new(response));
            }
            return deny(
                StatusCode::UNAUTHORIZED,
                "sso_session_required",
                "sign in at this site first",
            );
        };
        if sso.cross_site(req.method(), req.headers()) {
            return deny(
                StatusCode::FORBIDDEN,
                "cross_site_request",
                "cross-site requests may not use the sign-in session",
            );
        }
        Sso::strip_cookies(req.headers_mut());
        authenticate::strip_credentials(
            req.headers_mut(),
            site_auth.is_some_and(|s| s.forward_token),
        );
        let entry = session_entry(&user);
        if site_auth.is_some_and(|s| s.identity_headers) {
            set_identity(req.headers_mut(), &entry);
        }
        AuthOutcome::Allow(Principal {
            id: user.id,
            name: user.name,
            scopes: user.roles,
            claims: [("sub".to_string(), user.subject)].into(),
            auth_method: Some(VerifiedAuthMethod::Session),
            data: entry,
        })
    }
}

/// A signed-in user's quota identity, made for each request: equal IDs
/// (`entra:<oid>` signed in and with a bearer token) share no name or quota.
fn session_entry(user: &User) -> Arc<KeyEntry> {
    Arc::new(KeyEntry {
        id: user.id.clone(),
        name: user.name.clone(),
        hash: String::new(),
        enabled: true,
        models: None,
        rpm: 600,
        tpm: 1_000_000,
        max_concurrency: 32,
        created_at: wafi_common::util::unix_now(),
    })
}

fn set_identity(headers: &mut wafi_http_types::HeaderMap, entry: &KeyEntry) {
    if let Ok(v) = HeaderValue::from_str(&entry.id) {
        headers.insert(PRINCIPAL_HEADER, v);
    }
    if let Ok(v) = HeaderValue::from_str(&entry.name) {
        headers.insert(PRINCIPAL_NAME_HEADER, v);
    }
}

fn keys_command(matches: &Matches) -> anyhow::Result<()> {
    let file: PathBuf = matches.required("file");
    let (action, m) = matches.subcommand().expect("a subcommand is required");
    let mut keys = KeyFile::read(&file)?;
    match action {
        "create" => {
            let (entry, secret) = new_key(
                &m.required::<String>("name"),
                m.required("rpm"),
                m.required("tpm"),
                m.required("max-concurrency"),
                m.values("models"),
            );
            println!(
                "id:     {}\nsecret: {secret}\n(the secret is not stored and cannot be shown again)",
                entry.id
            );
            keys.keys.push(entry);
        }
        "list" => {
            for k in &keys.keys {
                println!(
                    "{}\t{}\tenabled={}\trpm={}\ttpm={}\tconcurrency={}\tmodels={}",
                    k.id,
                    k.name,
                    k.enabled,
                    k.rpm,
                    k.tpm,
                    k.max_concurrency,
                    k.models
                        .as_ref()
                        .map(|m| m.join(","))
                        .unwrap_or_else(|| "*".into())
                );
            }
            return Ok(());
        }
        _ => {
            let id: String = m.required("id");
            ensure!(keys.keys.iter().any(|k| k.id == id), "no key with id {id}");
            let enabled = action == "enable";
            keys.keys
                .iter_mut()
                .filter(|k| k.id == id)
                .for_each(|k| k.enabled = enabled);
        }
    }
    keys.write(&file).context("writing the keys file")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entra_auth() -> Arc<Auth> {
        let config: Config = toml::from_str("admin_token_file = \"/dev/null\"").unwrap();
        let app = App::new(config, "admin-test-secret".into()).unwrap();
        let auth: AuthConfig = toml::from_str(
            "[entra]\ntenants = [\"t\"]\naudiences = [\"a\"]\nmodels = [\"small\"]\n\
             rpm = 5\ntpm = 50\nmax_concurrency = 1",
        )
        .unwrap();
        let keys = KeyStore::from_entries(Vec::new());
        Auth::new(app, auth, keys, HashMap::new()).unwrap()
    }

    fn user(id: &str, name: &str) -> User {
        User {
            id: id.into(),
            subject: "s".into(),
            name: name.into(),
            roles: Vec::new(),
        }
    }

    fn bearer(id: &str) -> oauth::Principal {
        oauth::Principal {
            id: id.into(),
            provider: "entra".into(),
            subject: "s".into(),
            name: "token".into(),
            roles: Vec::new(),
            scopes: Vec::new(),
            claims: Default::default(),
            confirmation: Default::default(),
        }
    }

    #[tokio::test]
    async fn sign_in_and_bearer_quotas_of_one_identity_stay_apart() {
        for sign_in_first in [true, false] {
            let auth = entra_auth();
            let session = || session_entry(&user("entra:oid", "web"));
            let token = || authenticate::principal_entry(&auth, &bearer("entra:oid"));
            let (session, token) = if sign_in_first {
                let s = session();
                (s, token())
            } else {
                let t = token();
                (session(), t)
            };
            assert_eq!(token.models.as_deref(), Some(&["small".to_string()][..]));
            assert_eq!((token.rpm, token.tpm, token.max_concurrency), (5, 50, 1));
            assert_eq!((session.models.as_ref(), session.rpm), (None, 600));
        }
    }

    #[test]
    fn equal_subjects_of_two_sites_keep_their_own_names() {
        assert_eq!(session_entry(&user("sso:1", "ann")).name, "ann");
        assert_eq!(session_entry(&user("sso:1", "bob")).name, "bob");
    }
}
