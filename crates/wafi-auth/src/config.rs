//! Authentication configuration: top-level `keys_file`, `auth_lockout`,
//! `[entra]` and `[[oauth]]`, and per site `[sites.auth]`.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use anyhow::ensure;
use serde::Deserialize;

/// Tokens bound to their sender (the `cnf` claim): to the client certificate
/// (`x5t#S256`, RFC 8705) or to a DPoP key (`jkt`, RFC 9449).
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SenderConstraint {
    /// A bound token is accepted only with its proof; unbound ones as bearer
    /// tokens.
    #[default]
    Verify,
    /// Every token must be bound, and proven.
    Required,
    /// `cnf` is ignored: bound tokens are accepted as bearer tokens.
    Off,
}

/// The top-level keys this module owns in the gateway configuration.
pub const CONFIG_KEYS: &[&str] = &[
    "keys_file",
    "auth_lockout",
    "entra",
    "oauth",
    "admin_auth",
    "dpop",
];

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// API keys (`wafi-gateway keys`); reloaded when the file changes.
    pub keys_file: Option<PathBuf>,
    #[serde(default)]
    pub auth_lockout: AuthLockout,
    /// Microsoft Entra ID bearer tokens (a preset of `[[oauth]]`).
    pub entra: Option<Entra>,
    /// OAuth 2.0 / OpenID Connect providers whose bearer tokens are
    /// accepted, next to API keys.
    #[serde(default)]
    pub oauth: Vec<OAuth>,
    /// Operators of the admin API and console, signed in with an identity
    /// provider.
    pub admin_auth: Option<crate::admin::AdminAuthConfig>,
    /// How DPoP proofs are checked.
    #[serde(default)]
    pub dpop: crate::dpop::DpopConfig,
}

/// `[sites.auth]`: authentication on a proxy or static site. LLM sites
/// always authenticate, with every method.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteAuth {
    /// Accept API keys from `keys_file`.
    #[serde(default = "default_true")]
    pub api_keys: bool,
    /// OAuth providers accepted (`[[oauth]]` names, `entra`); all when
    /// absent, none when empty.
    pub oauth: Option<Vec<String>>,
    /// Paths that need no authentication (and their subpaths), compared
    /// normalized.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Name the caller to upstreams in `X-WaFi-Principal` and
    /// `X-WaFi-Principal-Name`.
    #[serde(default = "default_true")]
    pub identity_headers: bool,
    /// Pass a verified OAuth token on to the upstream (which checks it
    /// again). Off by default, as Envoy's `jwt_authn` and Istio: the
    /// upstream learns the caller from the identity headers. WaFi API keys
    /// are never passed on.
    #[serde(default)]
    pub forward_token: bool,
    /// The site's address as clients use it (`https://app.example.com`),
    /// when the gateway cannot tell (behind a terminator that changes the
    /// host or scheme): DPoP proofs name it.
    pub public_origin: Option<String>,
    /// Browser sign-in: requests without credentials are signed in at the
    /// provider and carry a session cookie.
    pub sso: Option<crate::sso::SsoConfig>,
    /// `[sites.auth.routes."<path>"]`: what the route of that `path` asks
    /// beyond the site.
    #[serde(default)]
    pub routes: BTreeMap<String, RouteAuth>,
}

/// What one route asks beyond its site's authentication. It narrows only:
/// nothing here accepts a credential the site does not.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteAuth {
    /// `false`: no API keys on this route.
    pub api_keys: Option<bool>,
    /// The OAuth providers accepted here, among the site's.
    pub oauth: Option<Vec<String>>,
    /// `false`: the browser sign-in's session is not accepted here.
    pub sso: Option<bool>,
    /// Scopes the caller must all hold.
    #[serde(default)]
    pub require_scopes: Vec<String>,
    /// Roles of which the caller must hold one.
    #[serde(default)]
    pub require_roles: Vec<String>,
}

impl RouteAuth {
    /// Whether a caller holding `scopes` and `roles` may use the route.
    pub fn permits(&self, scopes: &[String], roles: &[String]) -> bool {
        self.require_scopes.iter().all(|s| scopes.contains(s))
            && (self.require_roles.is_empty()
                || self.require_roles.iter().any(|r| roles.contains(r)))
    }
}

fn default_true() -> bool {
    true
}

/// Validate an OAuth/OIDC/admin URL: must parse via WHATWG `Url`, have no
/// userinfo or port 0, never target forbidden cloud-metadata/internal hosts
/// or forbidden backend IPs, and use `https://` (or `http://` strictly on
/// exact loopback `localhost` / `127.0.0.0/8` / `::1`).
pub(crate) fn validate_auth_url(raw: &str, label: &str) -> anyhow::Result<wafi_http::url::Url> {
    let parsed =
        wafi_http::url::Url::parse(raw).map_err(|e| anyhow::anyhow!("{label} is invalid: {e}"))?;
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "{label} must not contain userinfo"
    );
    ensure!(parsed.port() != Some(0), "{label} has invalid port 0");
    let is_loopback = match parsed.host() {
        wafi_http::url::Host::Domain(d) => {
            ensure!(
                !wafi_core::is_forbidden_metadata_host(d),
                "{label} cannot target metadata host {d}"
            );
            d == "localhost"
        }
        wafi_http::url::Host::Ipv4(v4) => {
            ensure!(
                !wafi_core::is_forbidden_backend_ip(std::net::IpAddr::V4(*v4)),
                "{label} cannot target forbidden IP {v4}"
            );
            v4.is_loopback()
        }
        wafi_http::url::Host::Ipv6(v6) => {
            ensure!(
                !wafi_core::is_forbidden_backend_ip(std::net::IpAddr::V6(*v6)),
                "{label} cannot target forbidden IP {v6}"
            );
            v6.is_loopback()
        }
    };
    ensure!(
        parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback),
        "{label} must be https (or http on loopback)"
    );
    Ok(parsed)
}

/// A scheme, host and port and nothing else: `https`, or `http` on loopback.
pub(crate) fn validate_origin(origin: &str, label: &str) -> anyhow::Result<()> {
    let url = validate_auth_url(origin, label)?;
    ensure!(
        url.path() == "/" && !origin.ends_with('/') && !origin.contains(['?', '#']),
        "{label} must be an origin such as https://app.example.com (no path, query or slash)"
    );
    Ok(())
}

/// A signature algorithm allow-list: not empty, only algorithms tokens are
/// verified with.
pub(crate) fn validate_algorithms(list: Option<&[String]>, label: &str) -> anyhow::Result<()> {
    let Some(list) = list else { return Ok(()) };
    ensure!(
        !list.is_empty(),
        "{label}: algorithms must not be empty (leave it out to accept every supported one)"
    );
    for alg in list {
        ensure!(
            crate::oauth::ALGORITHMS.contains(&alg.as_str()),
            "{label}: unsupported algorithm {alg:?} (supported: {})",
            crate::oauth::ALGORITHMS.join(", ")
        );
    }
    Ok(())
}

impl AuthConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        self.dpop.validate()?;
        if let Some(entra) = &self.entra {
            ensure!(!entra.tenants.is_empty(), "entra.tenants must not be empty");
            ensure!(
                !entra.audiences.is_empty(),
                "entra.audiences must not be empty"
            );
            validate_auth_url(&entra.jwks_url, "entra.jwks_url")?;
            validate_algorithms(entra.algorithms.as_deref(), "entra")?;
        }
        let mut names: HashSet<&str> = HashSet::new();
        if self.entra.is_some() {
            names.insert("entra");
        }
        for o in &self.oauth {
            ensure!(
                !o.name.is_empty()
                    && o.name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "oauth.name {:?}: letters, digits, - and _ only",
                o.name
            );
            ensure!(
                names.insert(&o.name),
                "oauth provider {} is defined twice (entra is taken by [entra])",
                o.name
            );
            ensure!(
                o.issuer.is_some() || o.introspection.is_some(),
                "oauth {}: set issuer (JWT access tokens) or introspection (opaque tokens)",
                o.name
            );
            ensure!(
                o.jwks_url.is_none() || o.issuer.is_some(),
                "oauth {}: jwks_url needs issuer",
                o.name
            );
            // Without an audience or scope, tokens the provider issued for
            // any other application would be accepted.
            ensure!(
                !o.audiences.is_empty() || !o.required_scopes.is_empty(),
                "oauth {}: set audiences or required_scopes",
                o.name
            );
            validate_algorithms(o.algorithms.as_deref(), &format!("oauth {}", o.name))?;
            if let Some(prefix) = o.token_prefix() {
                check_token_prefix(prefix, &o.name)?;
                let other = self.oauth.iter().find(|p| {
                    p.name != o.name
                        && p.token_prefix()
                            .is_some_and(|q| q.starts_with(prefix) || prefix.starts_with(q))
                });
                if let Some(other) = other {
                    anyhow::bail!(
                        "oauth {}: introspection.token_prefix overlaps that of oauth {}",
                        o.name,
                        other.name
                    );
                }
            }
            for url in o
                .issuer
                .iter()
                .chain(&o.jwks_url)
                .chain(o.introspection.as_ref().map(|i| &i.url))
            {
                validate_auth_url(url, &format!("oauth {} url", o.name))?;
            }
        }
        if let Some(admin) = &self.admin_auth {
            admin.validate()?;
        }
        Ok(())
    }

    /// Provider names (`entra` included).
    pub fn provider_names(&self) -> Vec<&str> {
        self.entra
            .iter()
            .map(|_| "entra")
            .chain(self.oauth.iter().map(|o| o.name.as_str()))
            .collect()
    }
}

impl SiteAuth {
    pub fn validate(&self, auth: &AuthConfig, site: &str) -> anyhow::Result<()> {
        let providers = auth.provider_names();
        for name in self.oauth.iter().flatten() {
            ensure!(
                providers.contains(&name.as_str()),
                "site {site}: auth.oauth names unknown provider {name}"
            );
        }
        let any_oauth = self
            .oauth
            .as_ref()
            .map_or(!providers.is_empty(), |o| !o.is_empty());
        ensure!(
            (self.api_keys && auth.keys_file.is_some()) || any_oauth || self.sso.is_some(),
            "site {site}: auth accepts no credentials (set keys_file, [[oauth]] providers or sso)"
        );
        if let Some(sso) = &self.sso {
            sso.validate(&format!("site {site}: auth.sso"))?;
            ensure!(
                self.public_origin.is_some(),
                "site {site}: auth.sso needs auth.public_origin"
            );
        }
        if let Some(origin) = &self.public_origin {
            validate_origin(origin, &format!("site {site}: auth.public_origin"))?;
        }
        for path in &self.exclude_paths {
            ensure!(
                path.starts_with('/') && !path.trim_end_matches('/').is_empty(),
                "site {site}: auth.exclude_paths: {path} must be a path below /"
            );
        }
        for (path, route) in &self.routes {
            let at = format!("site {site}: auth.routes.{path:?}");
            ensure!(
                route.api_keys != Some(true) || self.api_keys,
                "{at}: api_keys = true would accept keys the site does not"
            );
            ensure!(
                route.sso != Some(true) || self.sso.is_some(),
                "{at}: sso = true, but the site has no auth.sso"
            );
            for name in route.oauth.iter().flatten() {
                ensure!(
                    providers.contains(&name.as_str())
                        && self.oauth.as_ref().is_none_or(|o| o.contains(name)),
                    "{at}: oauth names {name}, which the site does not accept"
                );
            }
            let keys = self.api_keys && route.api_keys != Some(false) && auth.keys_file.is_some();
            let tokens = route
                .oauth
                .as_ref()
                .or(self.oauth.as_ref())
                .map_or(!providers.is_empty(), |o| !o.is_empty());
            let session = self.sso.is_some() && route.sso != Some(false);
            ensure!(keys || tokens || session, "{at}: accepts no credentials");
            ensure!(
                !wafi_core::paths::under_any(&self.exclude_paths, path),
                "{at}: the route is under auth.exclude_paths, so its rules never apply"
            );
        }
        Ok(())
    }

    /// Check `routes` against the paths of the site's routes: each names
    /// one, and a route below one with rules has rules of its own (the
    /// longest route serves a request, with its rules alone).
    pub fn validate_routes(&self, site: &str, paths: &[&str]) -> anyhow::Result<()> {
        for path in self.routes.keys() {
            ensure!(
                paths.contains(&path.as_str()),
                "site {site}: auth.routes.{path:?}: the site has no route with this path"
            );
        }
        for path in paths {
            let below = |parent: &&String| {
                *parent != path
                    && path
                        .strip_prefix(parent.trim_end_matches('/'))
                        .is_some_and(|rest| rest.starts_with('/'))
            };
            if !self.routes.contains_key(*path)
                && let Some(parent) = self.routes.keys().find(below)
            {
                anyhow::bail!(
                    "site {site}: route {path:?} is below {parent:?}, which has auth rules it \
                     would not get: give it its own auth.routes entry (empty for none)"
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entra {
    /// Tenant IDs whose tokens are accepted.
    pub tenants: Vec<String>,
    /// Accepted `aud` values. Include https://cognitiveservices.azure.com to
    /// accept the tokens Azure OpenAI SDKs request.
    pub audiences: Vec<String>,
    /// When set, the token's `roles` must contain at least one of these.
    #[serde(default)]
    pub required_roles: Vec<String>,
    /// When set, only these object IDs (users, service principals) are allowed.
    #[serde(default)]
    pub allowed_object_ids: Vec<String>,
    /// Models Entra principals may use; all when absent.
    pub models: Option<Vec<String>>,
    #[serde(default = "default_rpm")]
    pub rpm: u32,
    #[serde(default = "default_tpm")]
    pub tpm: u64,
    #[serde(default = "default_principal_concurrency")]
    pub max_concurrency: u32,
    #[serde(default = "default_jwks_url")]
    pub jwks_url: String,
    /// Signature algorithms accepted on its tokens (`RS256`, `ES256`, ...);
    /// every supported asymmetric one when absent.
    pub algorithms: Option<Vec<String>>,
    #[serde(default)]
    pub sender_constraint: SenderConstraint,
}

/// An OAuth 2.0 / OpenID Connect provider (Okta, Auth0, Keycloak, Amazon
/// Cognito, Google, Authing, ...). JWT access tokens are verified with the
/// provider's published keys; opaque tokens with its introspection endpoint.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuth {
    /// Names the provider in principal IDs (`name:subject`), logs and
    /// metrics.
    pub name: String,
    /// The `iss` of its JWT access tokens. Signing keys are found by OpenID
    /// Connect discovery under it, unless `jwks_url` is set.
    pub issuer: Option<String>,
    pub jwks_url: Option<String>,
    /// For opaque (non-JWT) access tokens.
    pub introspection: Option<Introspection>,
    /// Accepted `aud` values (any of them).
    #[serde(default)]
    pub audiences: Vec<String>,
    /// The claim naming the caller (dotted paths reach nested claims).
    #[serde(default = "default_subject_claim")]
    pub subject_claim: String,
    /// Claims tried, in order, for the name shown in logs.
    #[serde(default = "default_name_claims")]
    pub name_claims: Vec<String>,
    /// Scopes the token must all carry (`scope` or `scp`).
    #[serde(default)]
    pub required_scopes: Vec<String>,
    /// When set, the roles claim must contain at least one of these.
    #[serde(default)]
    pub required_roles: Vec<String>,
    /// Where roles are: `roles`, or e.g. `realm_access.roles` (Keycloak),
    /// `groups`, `cognito:groups`.
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    /// When set, only these subjects are allowed.
    #[serde(default)]
    pub allowed_subjects: Vec<String>,
    /// Claims that must have one of the listed values (e.g. a tenant or
    /// organisation ID).
    #[serde(default)]
    pub required_claims: BTreeMap<String, Vec<String>>,
    /// Signature algorithms accepted on its JWTs (`RS256`, `ES256`, ...);
    /// every supported asymmetric one when absent.
    pub algorithms: Option<Vec<String>>,
    /// Whether tokens bound to their sender must be proven.
    #[serde(default)]
    pub sender_constraint: SenderConstraint,
    /// Models this provider's callers may use; all when absent.
    pub models: Option<Vec<String>>,
    /// Limits per caller.
    #[serde(default = "default_rpm")]
    pub rpm: u32,
    #[serde(default = "default_tpm")]
    pub tpm: u64,
    #[serde(default = "default_principal_concurrency")]
    pub max_concurrency: u32,
}

/// RFC 7662 token introspection, authenticated with client_secret_basic.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Introspection {
    pub url: String,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    /// How long an active token's answer is reused (never past its expiry).
    #[serde(default = "default_introspection_cache")]
    pub cache_secs: u64,
    /// How this provider's opaque tokens start: it is then sent those alone,
    /// and no other provider is.
    pub token_prefix: Option<String>,
}

impl OAuth {
    pub(crate) fn token_prefix(&self) -> Option<&str> {
        self.introspection.as_ref()?.token_prefix.as_deref()
    }
}

/// A prefix must be text an opaque token can start with: neither a JWT (read
/// here, by its issuer) nor an API key.
fn check_token_prefix(prefix: &str, provider: &str) -> anyhow::Result<()> {
    ensure!(
        !prefix.is_empty() && prefix.len() <= 64 && prefix.bytes().all(|b| b.is_ascii_graphic()),
        "oauth {provider}: introspection.token_prefix must be 1 to 64 visible ASCII characters"
    );
    ensure!(
        !prefix.starts_with("eyJ") && !"eyJ".starts_with(prefix),
        "oauth {provider}: introspection.token_prefix {prefix:?} is how JWTs start"
    );
    ensure!(
        !prefix.starts_with(crate::keys::KEY_PREFIX),
        "oauth {provider}: introspection.token_prefix {prefix:?} is how API keys start"
    );
    Ok(())
}

/// Temporarily block client IPs that repeatedly fail authentication.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthLockout {
    pub max_failures: u32,
    pub window_secs: u64,
    pub block_secs: u64,
}

impl Default for AuthLockout {
    fn default() -> Self {
        Self {
            max_failures: 20,
            window_secs: 60,
            block_secs: 600,
        }
    }
}

fn default_subject_claim() -> String {
    "sub".into()
}

fn default_name_claims() -> Vec<String> {
    [
        "preferred_username",
        "email",
        "upn",
        "username",
        "client_id",
        "azp",
    ]
    .map(String::from)
    .to_vec()
}

fn default_roles_claim() -> String {
    "roles".into()
}

fn default_introspection_cache() -> u64 {
    60
}

fn default_rpm() -> u32 {
    600
}

fn default_tpm() -> u64 {
    1_000_000
}

fn default_principal_concurrency() -> u32 {
    32
}

fn default_jwks_url() -> String {
    "https://login.microsoftonline.com/common/discovery/v2.0/keys".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_providers_are_checked() {
        let check = |text: &str| {
            let auth: AuthConfig = toml::from_str(text).unwrap();
            auth.validate().map_err(|e| e.to_string())
        };
        let ok = "[[oauth]]\nname = \"okta\"\nissuer = \"https://example.okta.com\"\naudiences = [\"api://wafi\"]\n";
        assert_eq!(check(ok), Ok(()));
        assert!(
            check(&ok.replace("audiences = [\"api://wafi\"]", ""))
                .unwrap_err()
                .contains("audiences or required_scopes")
        );
        assert!(
            check(&ok.replace("https://example", "http://example"))
                .unwrap_err()
                .contains("https")
        );
        assert!(check(&format!("{ok}{ok}")).unwrap_err().contains("twice"));
        assert_eq!(
            check(&format!("{ok}algorithms = [\"ES256\", \"PS256\"]\n")),
            Ok(())
        );
        for bad in ["[]", "[\"HS256\"]", "[\"none\"]", "[\"es256\"]"] {
            assert!(
                check(&format!("{ok}algorithms = {bad}\n"))
                    .unwrap_err()
                    .contains("algorithm"),
                "{bad}"
            );
        }
        assert!(
            check("[[oauth]]\nname = \"x\"\naudiences = [\"a\"]\n")
                .unwrap_err()
                .contains("issuer")
        );
        let entra = "[entra]\ntenants = [\"t\"]\naudiences = [\"a\"]\n";
        assert!(
            check(&format!("{entra}{}", ok.replace("okta", "entra")))
                .unwrap_err()
                .contains("twice")
        );
    }

    #[test]
    fn site_auth_is_checked() {
        let auth: AuthConfig = toml::from_str(
            "keys_file = \"/k\"\n[[oauth]]\nname = \"okta\"\nissuer = \"https://o\"\naudiences = [\"a\"]\n",
        )
        .unwrap();
        let site = |text: &str| -> Result<(), String> {
            let s: SiteAuth = toml::from_str(text).unwrap();
            s.validate(&auth, "app").map_err(|e| e.to_string())
        };
        assert_eq!(site(""), Ok(()));
        assert_eq!(site("oauth = [\"okta\"]"), Ok(()));
        assert!(
            site("oauth = [\"nope\"]")
                .unwrap_err()
                .contains("unknown provider")
        );
        assert!(
            site("api_keys = false\noauth = []")
                .unwrap_err()
                .contains("accepts no credentials")
        );
        assert!(
            site("exclude_paths = [\"/\"]")
                .unwrap_err()
                .contains("below /")
        );
    }

    #[test]
    fn route_rules_only_narrow() {
        let auth: AuthConfig = toml::from_str(
            "keys_file = \"/k\"\n[[oauth]]\nname = \"okta\"\nissuer = \"https://o\"\n\
             audiences = [\"a\"]\n[[oauth]]\nname = \"other\"\nissuer = \"https://p\"\n\
             audiences = [\"a\"]\n",
        )
        .unwrap();
        let site = |text: &str| -> Result<(), String> {
            let s: SiteAuth = toml::from_str(text).unwrap();
            s.validate(&auth, "app").map_err(|e| e.to_string())?;
            s.validate_routes("app", &["/admin", "/admin/audit", "/shop"])
                .map_err(|e| e.to_string())
        };
        let rule = "[routes.\"/admin\"]\nrequire_roles = [\"admin\"]\n\
                    [routes.\"/admin/audit\"]\n";
        assert_eq!(site(rule), Ok(()));
        for (bad, why) in [
            (
                "api_keys = false\noauth = [\"okta\"]\n[routes.\"/shop\"]\napi_keys = true\n",
                "would accept keys",
            ),
            (
                "oauth = [\"okta\"]\n[routes.\"/shop\"]\noauth = [\"other\"]\n",
                "does not accept",
            ),
            ("[routes.\"/shop\"]\nsso = true\n", "no auth.sso"),
            (
                "[routes.\"/shop\"]\napi_keys = false\noauth = []\n",
                "accepts no credentials",
            ),
            (
                "exclude_paths = [\"/shop\"]\n[routes.\"/shop\"]\n",
                "never apply",
            ),
            ("[routes.\"/none\"]\n", "no route"),
            (
                "[routes.\"/admin\"]\nrequire_scopes = [\"x\"]\n",
                "its own auth.routes entry",
            ),
        ] {
            let err = site(bad).unwrap_err();
            assert!(err.contains(why), "{bad}: {err}");
        }
        let rule = RouteAuth {
            require_scopes: vec!["read".into(), "write".into()],
            require_roles: vec!["admin".into(), "ops".into()],
            ..Default::default()
        };
        let list = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert!(rule.permits(&list(&["read", "write"]), &list(&["ops"])));
        assert!(!rule.permits(&list(&["read"]), &list(&["ops"])));
        assert!(!rule.permits(&list(&["read", "write"]), &list(&["user"])));
        assert!(!rule.permits(&[], &[]));
    }

    #[test]
    fn token_prefixes_are_checked() {
        let provider = |name: &str, prefix: &str| {
            format!(
                "[[oauth]]\nname = \"{name}\"\naudiences = [\"a\"]\nintrospection = {{ url = \
                 \"https://{name}.example/i\", client_id = \"c\", client_secret_file = \"/s\", \
                 token_prefix = \"{prefix}\" }}\n"
            )
        };
        let check = |text: String| {
            let auth: AuthConfig = toml::from_str(&text).unwrap();
            auth.validate().map_err(|e| e.to_string())
        };
        assert_eq!(
            check(provider("a", "ory_at_") + &provider("b", "gho_")),
            Ok(())
        );
        for (bad, why) in [
            (provider("a", ""), "1 to 64"),
            (provider("a", "a b"), "1 to 64"),
            (provider("a", "eyJ"), "JWTs"),
            (provider("a", "e"), "JWTs"),
            (provider("a", "sk-wafi-x"), "API keys"),
            (provider("a", "ab") + &provider("b", "abc"), "overlaps"),
            (provider("a", "ab") + &provider("b", "ab"), "overlaps"),
        ] {
            let err = check(bad.clone()).unwrap_err();
            assert!(err.contains(why), "{bad}: {err}");
        }
    }

    #[test]
    fn auth_urls_reject_ssrf_userinfo_and_localhost_prefix_confusion() {
        assert!(validate_auth_url("https://idp.example.com/jwks", "jwks_url").is_ok());
        assert!(validate_auth_url("http://127.0.0.1:8080/jwks", "jwks_url").is_ok());
        assert!(validate_auth_url("http://localhost:8080/jwks", "jwks_url").is_ok());
        for bad in [
            "http://localhost.evil.com/jwks",
            "http://127.0.0.1.evil.com/jwks",
            "https://169.254.169.254/latest/meta-data/",
            "https://metadata.google.internal/jwks",
            "https://user:pass@idp.example.com/jwks",
            "https://idp.example.com:0/jwks",
            "http://idp.example.com/jwks",
        ] {
            assert!(
                validate_auth_url(bad, "jwks_url").is_err(),
                "expected auth URL rejection: {bad}"
            );
        }

        let bad_admin: AuthConfig =
            toml::from_str("[admin_auth]\nentra_tenant = \"../evil\"\nclient_id = \"c\"\n")
                .unwrap();
        assert!(bad_admin.validate().is_err());

        let bad_entra_jwks: AuthConfig = toml::from_str(
            "[entra]\ntenants = [\"t\"]\naudiences = [\"a\"]\njwks_url = \"http://169.254.169.254/keys\"\n",
        )
        .unwrap();
        assert!(bad_entra_jwks.validate().is_err());
    }
}
