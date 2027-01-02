//! Gateway configuration (`/etc/wafi/gateway.toml`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use std::collections::BTreeMap;

use anyhow::Context;
use serde::Deserialize;
use toml::Spanned;
use toml::de::{DeTable, DeValue};

mod edge;
mod route;
mod site;
mod tcp;
mod upstream;
mod validate;

pub use edge::{
    AcmeChallenge, CertificateFiles, DnsProvider, Edge, ExternalAccountBinding, FallbackCa,
    OnDemandTls, RequiredHeader, SecurityConfig, Tls, TlsVersion, Xdp, XdpAttach,
};
pub use route::{
    BulkheadConfig, Cache, ClientCertMode, ClientCerts, LbPolicy, LoadBalancing, Mirror, Retries,
    RetryOn, RouteCircuit, RouteTimeouts, Tracing,
};
pub use site::{
    CertificateName, Compression, Cors, ForwardAuth, HeaderOps, HeaderRules, Redirect, Rewrite,
    Site, SiteRoute, valid_site_name,
};
pub use tcp::{
    DnsPolicy, ProtocolPolicy, TcpHealthCheck, TcpLbPolicy, TcpProtocol, TcpProxy, TcpTls,
    UdpProtocol, UdpProxy, host_port,
};
pub use upstream::{
    Circuit, ClientAuth, Discovery, HealthCheck, HealthProtocol, SIGNING_ALGS, TcpUpstreamTls,
    Timeouts, UpstreamAuth, UpstreamPoolConfig, UpstreamTls,
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Public listener (HTTPS when `[tls]` is configured).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// TLS termination; plain HTTP when absent (local development only).
    pub tls: Option<Tls>,
    /// Optional plain-HTTP listener (usually :80) that redirects to HTTPS.
    pub http_redirect_listen: Option<SocketAddr>,
    /// Admin API and Prometheus metrics; keep on loopback.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: SocketAddr,
    /// TLS for the admin listener; plain HTTP when absent.
    pub admin_tls: Option<crate::admin_tls::AdminTls>,
    /// `GET /health` for a DNS traffic manager's probes (`crate::health`);
    /// none when absent. Open it to the probes only.
    pub health_listen: Option<SocketAddr>,
    pub admin_token_file: PathBuf,
    /// Scoped admin API tokens beside the admin token.
    #[serde(default)]
    pub admin_tokens: Vec<crate::admin_tokens::AdminTokenConfig>,
    /// JSON-lines request log; disabled when absent.
    pub request_log: Option<PathBuf>,
    /// Share of unremarkable requests logged: completed, below 400, with no
    /// WAF match or security refusal. Everything else is always logged.
    #[serde(default = "default_request_log_sample")]
    pub request_log_sample: f64,
    /// Metrics and request logs exported over OTLP/HTTP.
    pub otlp: Option<crate::otlp::Otlp>,
    /// Trust `X-Forwarded-For` from loopback peers (a local proxy). Off
    /// when the gateway terminates client connections itself.
    #[serde(default)]
    pub trust_loopback_forwarded_for: bool,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub circuit: Circuit,
    /// The limits of `tap` sites' mirrored requests.
    #[serde(default)]
    pub tap: TapLimits,
    #[serde(default)]
    pub upstream_pool: UpstreamPoolConfig,
    #[serde(default)]
    pub edge: Edge,
    /// Embedded OWASP CRS evaluation; disabled when absent.
    pub waf: Option<crate::waf::WafConfig>,
    /// Security policy (rules, IP sets, geography, bans, CRS tuning), audit
    /// log and state.
    #[serde(default)]
    pub security: SecurityConfig,
    /// Hostnames served and what each serves. Without sites, one LLM site
    /// answers every host.
    #[serde(default)]
    pub sites: Vec<Site>,
    /// The kernel packet filter run by `wafi-gateway xdp run` (a separate,
    /// privileged process).
    pub xdp: Option<Xdp>,
    /// Also serve HTTP/3 (QUIC) on UDP at the `listen` address; needs
    /// `[tls]` and the UDP port open. Responses advertise it (Alt-Svc).
    #[serde(default)]
    pub http3: bool,
    /// Layer-4 proxies: TCP listeners forwarding connections (databases,
    /// MQTT, any TLS service by name).
    #[serde(default)]
    pub tcp: Vec<TcpProxy>,
    /// UDP proxies: datagrams forwarded to upstreams, replies sent back
    /// (DNS, games, VoIP).
    #[serde(default)]
    pub udp: Vec<UdpProxy>,
    /// Watch the network link for floods that fill it.
    pub volumetric: Option<crate::security::volumetric::VolumetricConfig>,
    /// Client certificates (mutual TLS) for sites and TCP proxies that ask
    /// for them: the CAs they must chain to.
    pub client_certs: Option<ClientCerts>,
    /// Distributed tracing (OpenTelemetry, exported over OTLP/HTTP).
    pub tracing: Option<Tracing>,
    /// Top-level settings of extension modules (`keys_file`, `models`,
    /// ...), by key; each module reads its own (see [`Config::section`]).
    #[serde(skip)]
    pub ext: Sections,
}

/// What a site serves: `proxy` (upstream servers), `static` (files), or a
/// kind an extension adds (`llm`). Sites that name none get the product's
/// default kind.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Deserialize)]
#[serde(transparent)]
pub struct SiteKind(pub String);

impl SiteKind {
    pub const PROXY: &'static str = "proxy";
    pub const STATIC: &'static str = "static";
    /// Mirrored copies of requests, judged and answered 204 (`crate::tap`).
    pub const TAP: &'static str = "tap";

    pub fn new(kind: &str) -> Self {
        Self(kind.to_string())
    }
    pub fn proxy() -> Self {
        Self::new(Self::PROXY)
    }
    pub fn static_files() -> Self {
        Self::new(Self::STATIC)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// The kind, or the product's default when none is named.
    pub fn resolved(&self) -> &str {
        if self.0.is_empty() {
            crate::ext::product().default_kind
        } else {
            &self.0
        }
    }
    /// Served by the core (proxy or files), as opposed to an extension.
    /// A site naming no kind has the product's default.
    pub fn is_web(&self) -> bool {
        let kind = self.resolved();
        kind == Self::PROXY || kind == Self::STATIC
    }
}

impl PartialEq<&str> for SiteKind {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl std::fmt::Display for SiteKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// How much mirrored traffic `tap` sites judge at once; more is dropped
/// (answered 204 unjudged), so that tap work never holds up the sender or
/// inline requests.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TapLimits {
    /// Mirrored requests being read or judged at once.
    pub max_in_flight: usize,
    /// Bytes their bodies (and decoded copies) may hold, apart from
    /// `edge.max_buffered_body_bytes`.
    pub max_buffered_bytes: usize,
}

impl Default for TapLimits {
    fn default() -> Self {
        Self {
            max_in_flight: 64,
            max_buffered_bytes: 64 << 20,
        }
    }
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:8080".parse().unwrap()
}
fn default_admin_listen() -> SocketAddr {
    "127.0.0.1:9101".parse().unwrap()
}
fn default_true() -> bool {
    true
}
fn default_request_log_sample() -> f64 {
    1.0
}

fn default_max_body_bytes() -> usize {
    1024 * 1024
}

impl Default for Config {
    /// Development defaults; production values come from the config file.
    fn default() -> Self {
        Self {
            listen: default_listen(),
            tls: None,
            http_redirect_listen: None,
            admin_listen: default_admin_listen(),
            admin_tls: None,
            health_listen: None,
            admin_token_file: PathBuf::new(),
            admin_tokens: Vec::new(),
            request_log: None,
            request_log_sample: 1.0,
            otlp: None,
            trust_loopback_forwarded_for: false,
            max_body_bytes: default_max_body_bytes(),
            timeouts: Timeouts::default(),
            circuit: Circuit::default(),
            tap: TapLimits::default(),
            upstream_pool: UpstreamPoolConfig::default(),
            edge: Edge::default(),
            waf: None,
            security: SecurityConfig::default(),
            sites: Vec::new(),
            xdp: None,
            http3: false,
            tcp: Vec::new(),
            udp: Vec::new(),
            volumetric: None,
            client_certs: None,
            tracing: None,
            ext: Sections::default(),
        }
    }
}

impl Config {
    /// The largest request body a site or route accepts: the WAF's
    /// `SecRequestBodyLimit`, so that the WAF refuses no body a site takes
    /// (each route's own limit applies before the WAF reads it).
    pub fn largest_body_limit(&self) -> usize {
        self.sites
            .iter()
            .flat_map(|s| {
                let routes = s.routes.iter().map(|r| r.max_body_bytes);
                std::iter::once(s.max_body_bytes).chain(routes)
            })
            .flatten()
            .fold(self.max_body_bytes, usize::max)
    }

    /// Read the configuration file: the core's settings and those of the
    /// installed modules ([`crate::ext::install`]), all checked.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let config = Self::parse(&raw).with_context(|| format!("parsing {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    /// Parse configuration text (not checked). Keys of installed modules
    /// are set aside for them, in `ext` and each site's `ext`; any other
    /// unknown key is an error.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        // Module settings are read later, from the parsed values: they keep
        // borrowing the text, which a process loads once or twice.
        let text: &'static str = Box::leak(text.to_owned().into_boxed_str());
        let modules = crate::ext::modules();
        let mut root = DeTable::parse(text).map_err(|e| with_input(e, text))?;
        let mut sections = BTreeMap::new();
        for key in modules.iter().flat_map(|m| m.config_keys()) {
            if let Some(value) = root.get_mut().remove(*key) {
                sections.insert(key.to_string(), value);
            }
        }
        let site_keys: Vec<&str> = modules
            .iter()
            .flat_map(|m| m.site_keys())
            .copied()
            .collect();
        let route_keys: Vec<&str> = modules
            .iter()
            .flat_map(|m| m.route_keys())
            .copied()
            .collect();
        let mut site_sections = Vec::new();
        if let Some(sites) = root.get_mut().get_mut("sites")
            && let DeValue::Array(sites) = sites.get_mut()
        {
            for site in sites.iter_mut() {
                let (mut own, mut routes) = (BTreeMap::new(), Vec::new());
                if let DeValue::Table(table) = site.get_mut() {
                    own = take_keys(table, &site_keys);
                    if let Some(list) = table.get_mut("routes")
                        && let DeValue::Array(list) = list.get_mut()
                    {
                        for route in list.iter_mut() {
                            routes.push(match route.get_mut() {
                                DeValue::Table(table) => take_keys(table, &route_keys),
                                _ => BTreeMap::new(),
                            });
                        }
                    }
                }
                site_sections.push((own, routes));
            }
        }
        let mut config = Config::deserialize(toml::de::Deserializer::from(root))
            .map_err(|e| with_input(e, text))?;
        config.ext = Sections {
            source: text,
            values: sections,
        };
        for (site, (own, routes)) in config.sites.iter_mut().zip(site_sections) {
            site.ext = own;
            for (route, own) in site.routes.iter_mut().zip(routes) {
                route.ext = own;
            }
        }
        config.resolve_kinds();
        Ok(config)
    }

    /// Sites that name no kind get the product's default; routes that name
    /// none, theirs ([`SiteRoute::kind_in`]).
    pub fn resolve_kinds(&mut self) {
        for site in &mut self.sites {
            if site.kind.0.is_empty() {
                site.kind = SiteKind::new(crate::ext::product().default_kind);
            }
            for route in &mut site.routes {
                if route.kind.0.is_empty() {
                    route.kind = SiteKind::new(route.kind_in(site.kind.as_str()));
                }
            }
        }
    }

    /// A module's settings: its top-level keys, read together as `T`.
    pub fn section<T: serde::de::DeserializeOwned>(&self, keys: &[&str]) -> anyhow::Result<T> {
        let mut table = DeTable::new();
        for key in keys {
            if let Some(value) = self.ext.values.get(*key) {
                table.insert(
                    Spanned::new(0..0, std::borrow::Cow::Owned(key.to_string())),
                    value.clone(),
                );
            }
        }
        T::deserialize(toml::de::Deserializer::from(Spanned::new(0..0, table)))
            .map_err(|e| with_input(e, self.ext.source))
    }

    /// A module's setting in a site (`[sites.auth]`, say), if present.
    pub fn site_section<T: serde::de::DeserializeOwned>(
        &self,
        site: &Site,
        key: &str,
    ) -> anyhow::Result<Option<T>> {
        self.own_section(site.ext.get(key), "sites", key)
    }

    /// A module's setting in a route (`[[sites.routes]]`), if present.
    pub fn route_section<T: serde::de::DeserializeOwned>(
        &self,
        route: &SiteRoute,
        key: &str,
    ) -> anyhow::Result<Option<T>> {
        self.own_section(route.ext.get(key), "sites.routes", key)
    }

    fn own_section<T: serde::de::DeserializeOwned>(
        &self,
        value: Option<&Spanned<DeValue<'static>>>,
        table: &str,
        key: &str,
    ) -> anyhow::Result<Option<T>> {
        let Some(value) = value else {
            return Ok(None);
        };
        T::deserialize(toml::de::ValueDeserializer::from(value.clone()))
            .map(Some)
            .map_err(|e| with_input(e, self.ext.source))
            .with_context(|| format!("{table}.{key}"))
    }
}

/// Take the modules' keys out of a table, for them to read.
fn take_keys(
    table: &mut DeTable<'static>,
    keys: &[&str],
) -> BTreeMap<String, Spanned<DeValue<'static>>> {
    let mut own = BTreeMap::new();
    for key in keys {
        if let Some(value) = table.remove(*key) {
            own.insert(key.to_string(), value);
        }
    }
    own
}

/// Settings of extension modules, with the text they came from (for error
/// positions).
#[derive(Clone, Debug, Default)]
pub struct Sections {
    pub source: &'static str,
    pub values: BTreeMap<String, Spanned<DeValue<'static>>>,
}

impl Sections {
    pub fn contains(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    /// Settings given as TOML text (tests, embedding).
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let text: &'static str = Box::leak(text.to_owned().into_boxed_str());
        let root = DeTable::parse(text).map_err(|e| with_input(e, text))?;
        let values = root
            .into_inner()
            .into_iter()
            .map(|(k, v)| (k.into_inner().into_owned(), v))
            .collect();
        Ok(Self {
            source: text,
            values,
        })
    }
}

/// A TOML error rendered with its line and column.
fn with_input(mut e: toml::de::Error, text: &str) -> anyhow::Error {
    e.set_input(Some(text));
    anyhow::anyhow!("{e}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The integrated settings parse as documented. What protects a site
    /// (the WAF's mode, API protection) is the security policy's
    /// (`[sites.<name>]`, #175), not a site's here: the old keys are refused.
    #[test]
    fn waf_switches() {
        let parse = |text: &str| -> Result<Config, String> {
            let text = format!("admin_token_file = \"/dev/null\"\n{text}");
            let config = Config::parse(&text).map_err(|e| e.to_string())?;
            config.validate().map_err(|e| e.to_string())?;
            Ok(config)
        };
        let config = parse(
            "[waf]\nsemantic = false\n\
             [[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nupstreams = [\"http://127.0.0.1:1\"]\n\
             grpc = true\nmax_body_bytes = 4194304\n",
        )
        .unwrap();
        let waf = config.waf.as_ref().unwrap();
        assert_eq!((waf.semantic, waf.crs.is_none()), (false, true));
        assert_eq!(config.largest_body_limit(), 4 << 20);
        // No old names (no compatibility), and no `[sites.api]` here.
        for old in [
            "[waf]\nrules = []\nenforce = \"block\"\n",
            "[waf]\nmode = \"block\"\n",
            "[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nupstreams = [\"http://127.0.0.1:1\"]\nwaf = \"block\"\n",
            "[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nupstreams = [\"http://127.0.0.1:1\"]\n[sites.api]\nmode = \"block\"\n",
            "[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nupstreams = [\"http://127.0.0.1:1\"]\ngrpc = true\n[sites.api.grpc]\nmode = \"block\"\n",
        ] {
            assert!(parse(old).is_err(), "{old}");
        }
    }

    #[test]
    fn acme_settings_are_checked() {
        let check = |redirect: &str, tls: &str| {
            let text = format!("mode = \"acme\"\ncache_dir = \"/tmp\"\n{tls}");
            let config = Config {
                tls: Some(toml::from_str(&text).map_err(|e| e.to_string())?),
                http_redirect_listen: (!redirect.is_empty()).then(|| redirect.parse().unwrap()),
                ..Config::default()
            };
            config.validate().map_err(|e| e.to_string())
        };
        assert_eq!(check("", "domains = [\"a.example.com\"]"), Ok(()));
        assert!(
            check("", "domains = [\"*.example.com\"]")
                .unwrap_err()
                .contains("wildcard")
        );
        assert!(
            check("", "domains = [\"bad name\"]")
                .unwrap_err()
                .contains("not a host name")
        );
        let dns = "dns = { provider = \"exec\", command = [\"/bin/hook\"] }";
        assert_eq!(
            check(
                "",
                &format!("challenge = \"dns-01\"\ndomains = [\"*.example.com\"]\n{dns}")
            ),
            Ok(())
        );
        assert!(
            check("", "challenge = \"dns-01\"")
                .unwrap_err()
                .contains("needs [tls] dns")
        );
        assert!(
            check("", "dns = { provider = \"exec\", command = [] }")
                .unwrap_err()
                .contains("command")
        );
        assert!(
            check(
                "",
                "dns = { provider = \"azure\", subscription = \"s\", resource_group = \"g\", zone = \"\" }"
            )
            .unwrap_err()
            .contains("zone")
        );
        assert!(
            check("", "challenge = \"http-01\"")
                .unwrap_err()
                .contains("http_redirect_listen")
        );
        assert_eq!(check("0.0.0.0:80", "challenge = \"http-01\""), Ok(()));
        // On demand: an open door unless restricted.
        assert!(
            check("", "on_demand = {}")
                .unwrap_err()
                .contains("allow or ask")
        );
        assert_eq!(
            check("", "on_demand = { allow = [\"*.customers.example.com\"] }"),
            Ok(())
        );
        assert!(
            check("", "on_demand = { ask = \"file:///etc/passwd\" }")
                .unwrap_err()
                .contains("http(s)")
        );
        assert!(
            check("", "on_demand = { allow = [\"a.com\"], per_minute = 0 }")
                .unwrap_err()
                .contains("per_minute")
        );
    }

    /// A route's health check replaces its site's; its circuit settings go
    /// over the site's and `[circuit]`'s.
    #[test]
    fn routes_set_their_own_health_checks_and_circuits() {
        let config = Config::parse(
            "admin_token_file = \"/unused\"\n[circuit]\nopen_ms = 7000\n\
             [[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nupstreams = [\"http://u\"]\n\
             health_check = { path = \"/s\" }\ncircuit = { consecutive_failures = 5, max_ejection_percent = 50 }\n\
             [[sites.routes]]\npath = \"/r/\"\nupstreams = [\"http://v\"]\n\
             health_check = { path = \"/r\", expected_status = [204] }\ncircuit = { consecutive_failures = 2 }\n\
             [[sites.routes]]\npath = \"/files/\"\nroot = \"/tmp\"\n",
        )
        .unwrap();
        config.validate().unwrap();
        let sites = crate::sites::Sites::from_config(&config).unwrap();
        let site = sites.all().into_iter().next().unwrap();
        let route = |prefix: &str| site.routes.iter().find(|r| r.prefix == prefix).unwrap();
        let settings = |prefix: &str| {
            let route = route(prefix);
            let c = &route.circuit;
            (
                route.health_check.as_ref().map(|h| h.path()),
                (c.open_ms, c.consecutive_failures, c.max_ejection_percent),
            )
        };
        assert_eq!(settings("/"), (Some("/s"), (7000, 5, 50)));
        assert_eq!(settings("/r/"), (Some("/r"), (7000, 2, 50)));
        assert_eq!(settings("/files/"), (None, (7000, 5, 50)));
        let refused = |text: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\n{text}"
            ))
            .and_then(|c| c.validate())
            .map_err(|e| format!("{e:#}"))
            .unwrap_err()
        };
        for (text, error) in [
            (
                "upstreams = [\"http://u\"]\ncircuit = { max_ejection_percent = 101 }\n",
                "max_ejection_percent",
            ),
            (
                "upstreams = [\"http://u\"]\nhealth_check = { expected_status = [99] }\n",
                "expected_status",
            ),
            (
                "root = \"/tmp\"\nkind = \"static\"\n[[sites.routes]]\npath = \"/x/\"\nroot = \"/tmp\"\nhealth_check = {}\n",
                "needs upstreams",
            ),
        ] {
            let refused = refused(text);
            assert!(refused.contains(error), "{text}: {refused}");
        }
    }

    /// A gRPC site is checked with the health protocol unless its check names
    /// a `path` (or `type = "http"`), which is GET over HTTP/1.1.
    #[test]
    fn health_checks_ask_what_the_site_speaks() {
        let check = |grpc: bool, check: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nupstreams = [\"http://u\"]\ngrpc = {grpc}\nhealth_check = {{ {check} }}\n"
            ))
            .and_then(|c| c.validate().map(|()| c))
            .map(|c| c.sites[0].health_check.as_ref().unwrap().protocol(grpc))
            .map_err(|e| format!("{e:#}"))
        };
        use HealthProtocol::{Grpc, Http};
        assert_eq!(check(false, ""), Ok(Http));
        assert_eq!(check(false, "path = \"/healthz\""), Ok(Http));
        assert_eq!(check(true, ""), Ok(Grpc));
        assert_eq!(check(true, "service = \"a.B\""), Ok(Grpc));
        assert_eq!(
            check(true, "type = \"http\", path = \"/healthz\""),
            Ok(Http)
        );
        // A path without a type, as 0.2 accepted it, is an HTTP check.
        assert_eq!(check(true, "path = \"/healthz\""), Ok(Http));
        assert_eq!(check(true, "path = \"/\""), Ok(Http));
        assert_eq!(check(true, "type = \"grpc\", path = \"/\""), Ok(Grpc));
        for (grpc, text, error) in [
            (true, "type = \"grpc\", path = \"/healthz\"", "takes none"),
            (
                true,
                "path = \"/healthz\", service = \"a.B\"",
                "gRPC checks",
            ),
            (false, "type = \"grpc\"", "grpc = true"),
            (false, "service = \"a.B\"", "gRPC checks"),
            (true, "type = \"tcp\"", "unknown variant"),
        ] {
            let refused = check(grpc, text).unwrap_err();
            assert!(refused.contains(error), "{text}: {refused}");
        }
    }

    #[test]
    fn trusted_identity_headers_must_name_identity_headers() {
        let check = |trusted: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nkind = \"proxy\"\nupstreams = [\"http://u\"]\ntrusted_identity_headers = [{trusted}]\n"
            ))
            .and_then(|c| c.validate())
            .map_err(|e| format!("{e:#}"))
        };
        assert_eq!(
            check("\"X-Forwarded-User\", \"x-auth-request-email\""),
            Ok(())
        );
        assert!(
            check("\"X-Forwarded-For\"")
                .unwrap_err()
                .contains("not an identity header")
        );
        assert!(
            check("\"bad name\"")
                .unwrap_err()
                .contains("not a header name")
        );
    }

    #[test]
    fn upstream_access_is_checked() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-config-upstream");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("secret");
        std::fs::write(&file, "s").unwrap();
        let file = file.display().to_string();
        let check = |upstream: &str, settings: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nkind = \"proxy\"\nupstreams = [\"{upstream}\"]\n{settings}\n"
            ))
            .and_then(|c| c.validate())
            .map_err(|e| format!("{e:#}"))
        };
        let oauth = |url: &str| {
            format!(
                "upstream_auth = {{ kind = \"oauth\", token_url = \"{url}\", client_id = \"c\", client_secret_file = \"{file}\" }}"
            )
        };
        assert_eq!(check("http://u", &oauth("https://idp.test/token")), Ok(()));
        assert!(check("http://u", &oauth("http://127.0.0.1:9000/token")).is_ok());
        // The client secret is not sent in clear over the network.
        assert!(
            check("http://u", &oauth("http://idp.test/token"))
                .unwrap_err()
                .contains("https")
        );
        let key = |extra: &str| {
            format!("upstream_auth = {{ kind = \"api_key\", key_file = \"{file}\"{extra} }}")
        };
        assert!(check("http://u", &key("")).is_ok());
        assert!(
            check("http://u", &key(", header = \"host\""))
                .unwrap_err()
                .contains("cannot carry")
        );
        assert!(
            check("http://u", &key(", scheme = \"a b\""))
                .unwrap_err()
                .contains("one word")
        );
        assert!(
            check(
                "http://u",
                "upstream_auth = { kind = \"api_key\", key_file = \"/nonexistent\" }"
            )
            .unwrap_err()
            .contains("not a file")
        );
        let tls = |fields: &str| format!("upstream_tls = {{ {fields} }}");
        let ca = format!("ca_file = \"{file}\"");
        assert!(check("https://u", &tls(&ca)).is_ok());
        // Nothing to apply it to over plain HTTP.
        assert!(
            check("http://u", &tls(&ca))
                .unwrap_err()
                .contains("no https://")
        );
        assert!(
            check("https://u", &tls(&format!("cert_file = \"{file}\"")))
                .unwrap_err()
                .contains("go together")
        );
        assert!(
            check("https://u", &tls(""))
                .unwrap_err()
                .contains("set cert_file")
        );
        let jwt = |extra: &str| {
            format!(
                "upstream_auth = {{ kind = \"oauth\", token_url = \"https://idp.test/token\", client_id = \"c\", client_auth = \"private_key_jwt\"{extra} }}"
            )
        };
        assert_eq!(
            check(
                "http://u",
                &jwt(&format!(", private_key_file = \"{file}\", dpop = true"))
            ),
            Ok(())
        );
        assert!(
            check("http://u", &jwt(""))
                .unwrap_err()
                .contains("needs private_key_file")
        );
        assert!(
            check(
                "http://u",
                &jwt(&format!(
                    ", private_key_file = \"{file}\", client_secret_file = \"{file}\""
                ))
            )
            .unwrap_err()
            .contains("not client_secret_file")
        );
        assert!(
            check(
                "http://u",
                &jwt(&format!(
                    ", private_key_file = \"{file}\", signing_alg = \"HS256\""
                ))
            )
            .unwrap_err()
            .contains("signing_alg")
        );
        // A secret is needed otherwise.
        assert!(check("http://u", "upstream_auth = { kind = \"oauth\", token_url = \"https://idp.test/token\", client_id = \"c\" }")
            .unwrap_err()
            .contains("client_secret_file"));
        // TCP proxies: true, or settings checked as for sites.
        let tcp = |tls: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n[[tcp]]\nname = \"t\"\nlisten = \"127.0.0.1:1\"\nupstreams = [\"u:1\"]\nupstream_tls = {tls}\n"
            ))
            .and_then(|c| c.validate())
            .map_err(|e| format!("{e:#}"))
        };
        assert_eq!(tcp("true"), Ok(()));
        assert_eq!(tcp(&format!("{{ ca_file = \"{file}\" }}")), Ok(()));
        assert!(
            tcp(&format!("{{ cert_file = \"{file}\" }}"))
                .unwrap_err()
                .contains("go together")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sites_are_named_and_routes_checked() {
        let check = |sites: &str| {
            Config::parse(&format!("admin_token_file = \"/unused\"\n{sites}"))
                .and_then(|c| c.validate())
                .map_err(|e| format!("{e:#}"))
        };
        let site = |name: &str, host: &str| {
            format!(
                "[[sites]]\nname = \"{name}\"\nhosts = [\"{host}\"]\nupstreams = [\"http://u\"]\n"
            )
        };
        assert_eq!(
            check(&(site("app", "a.test") + &site("app-2", "b.test"))),
            Ok(())
        );
        // Required, a slug, unique.
        let e = check("[[sites]]\nhosts = [\"a.test\"]\nupstreams = [\"http://u\"]\n").unwrap_err();
        assert!(e.contains("missing field `name`"), "{e}");
        for bad in ["", "App", "a.test", "-a", "a_b", "a b", &"a".repeat(64)] {
            let e = check(&site(bad, "a.test")).unwrap_err();
            assert!(e.contains("lower-case letters, digits and -"), "{bad}: {e}");
        }
        let e = check(&(site("app", "a.test") + &site("app", "b.test"))).unwrap_err();
        assert!(e.contains("site name app is used twice"), "{e}");
        // Routes: below /, once each; their kinds as their settings say.
        let routes = |routes: &str| check(&(site("app", "a.test") + routes));
        assert_eq!(
            routes(
                "[[sites.routes]]\npath = \"/a/\"\nupstreams = [\"http://v\"]\n[[sites.routes]]\npath = \"/a\"\nkind = \"proxy\"\nupstreams = [\"http://w\"]\n"
            ),
            Ok(())
        );
        for (route, error) in [
            (
                "path = \"a/\"\nupstreams = [\"http://v\"]",
                "route path a/ must start with /",
            ),
            ("path = \"/a/\"", "route /a/: a proxy route needs upstreams"),
            (
                "path = \"/a/\"\nkind = \"static\"\nupstreams = [\"http://v\"]",
                "route /a/: a static route needs a root",
            ),
            (
                "path = \"/a/\"\nkind = \"llm\"",
                "route /a/: kind llm is not served by wafi-core",
            ),
            (
                "path = \"/\"\nupstreams = [\"http://v\"]\nstrip_prefix = true",
                "strip_prefix has nothing to strip",
            ),
            (
                "path = \"/a/\"\nupstreams = [\"ftp://v\"]",
                "must be an http(s) URL",
            ),
        ] {
            let e = routes(&format!("[[sites.routes]]\n{route}\n")).unwrap_err();
            assert!(e.contains(error), "{route}: {e}");
            assert!(e.starts_with("site app: "), "{e}");
        }
        let twice = "[[sites.routes]]\npath = \"/a/\"\nupstreams = [\"http://v\"]\n";
        let e = routes(&format!("{twice}{twice}")).unwrap_err();
        assert!(e.contains("route /a/ is defined twice"), "{e}");
        // Routes differing only in case: two routes, or one where the
        // upstreams ignore case.
        let cased = "[[sites.routes]]\npath = \"/A/\"\nupstreams = [\"http://v\"]\n";
        assert_eq!(routes(&format!("{twice}{cased}")), Ok(()));
        let e = check(&format!(
            "{}path_case = \"insensitive\"\n{twice}{cased}",
            site("app", "a.test")
        ))
        .unwrap_err();
        assert!(e.contains("route /A/ is defined twice"), "{e}");
        let e = check(&format!(
            "{}path_case = \"ignore\"\n",
            site("app", "a.test")
        ))
        .unwrap_err();
        assert!(e.contains("`insensitive`"), "{e}");
        // Kinds resolved at parse: the route's own, else what it names.
        let config = Config::parse(&format!(
            "admin_token_file = \"/unused\"\n{}[[sites.routes]]\npath = \"/a/\"\nupstreams = [\"http://v\"]\n",
            site("app", "a.test")
        ))
        .unwrap();
        assert_eq!(config.sites[0].kind, "proxy");
        assert_eq!(config.sites[0].routes[0].kind, "proxy");
    }

    #[test]
    fn site_rules_are_checked() {
        let check = |site: &str, extra: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n{extra}\n[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nkind = \"proxy\"\nupstreams = [\"http://u1\", \"http://u2\"]\n{site}\n"
            ))
            .and_then(|c| c.validate())
            .map_err(|e| format!("{e:#}"))
        };
        let fails = |site: &str, text: &str| {
            let error = check(site, "").unwrap_err();
            assert!(error.contains(text), "{site}: {error}");
        };
        assert_eq!(
            check(
                "lb = { policy = \"round_robin\", weights = [2, 1] }\nretries = { tries = 2, on = [\"connect_failure\", \"5xx\"] }\ntimeouts = { first_byte_ms = 500 }\ncache = { default_ttl_secs = 10 }\nredirects = [{ path = \"/a\", to = \"https://b.test{uri}\", status = 308 }]\nrewrites = [{ regex = \"^/x/(.*)\", to = \"/y/$1\" }]\n[sites.headers.request]\nset = { \"X-Id\" = \"{request_id}\" }\n[sites.cors]\nallow_origins = [\"https://*.example.com\"]\nallow_credentials = true",
                ""
            ),
            Ok(())
        );
        fails("lb = { weights = [1] }", "one per upstream");
        fails("lb = { policy = \"header\" }", "lb.header");
        fails(
            "lb = { policy = \"cookie\", cookie = \"a b\" }",
            "cookie name",
        );
        fails("retries = { tries = 0 }", "retries.tries");
        fails(
            "redirects = [{ path = \"/a\", to = \"{path}\" }]",
            "must start with /",
        );
        fails(
            "redirects = [{ path = \"/a\", to = \"/b\", status = 200 }]",
            "not a redirect",
        );
        fails("rewrites = [{ regex = \"(\", to = \"/b\" }]", "regex");
        fails(
            "rewrites = [{ path = \"/a\", to = \"https://b.test/\" }]",
            "must start with /",
        );
        fails(
            "[sites.headers.request]\nset = { \"X\" = \"{nope}\" }",
            "unknown placeholder",
        );
        fails(
            "[sites.headers.response]\nremove = [\"Content-Length\"]",
            "managed by the gateway",
        );
        fails(
            "[sites.headers.request]\nset = { \"X-WaFi-Principal\" = \"admin\" }",
            "managed by the gateway",
        );
        fails(
            "[sites.cors]\nallow_origins = [\"*\"]\nallow_credentials = true",
            "allow_credentials",
        );
        fails(
            "[sites.cors]\nallow_origins = [\"https://a.test/path\"]",
            "allow_origins",
        );
        fails("client_certs = \"required\"", "[client_certs]");
        fails(
            "forward_client_cert = true",
            "forward_client_cert needs client_certs",
        );
        let tracing = |ratio: &str| {
            check(
                "",
                &format!(
                    "[tracing]\nendpoint = \"http://c:4318/v1/traces\"\nsample_ratio = {ratio}"
                ),
            )
        };
        assert_eq!(tracing("0.5"), Ok(()));
        assert!(tracing("1.5").unwrap_err().contains("sample_ratio"));
    }

    #[test]
    fn xdp_settings_are_checked() {
        let check = |xdp: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n[security]\npolicy_file = \"/unused\"\n[xdp]\ninterface = \"eth0\"\n{xdp}\n"
            ))
            .and_then(|c| c.validate())
            .map_err(|e| format!("{e:#}"))
        };
        assert_eq!(
            check(
                "drop_closed_ports = true\nopen_ports = [22]\nquic_per_second = 10\ndeny_countries = [\"KP\"]\ndeny_asns = [64496]"
            ),
            Ok(())
        );
        assert!(
            check("deny_countries = [\"Korea\"]")
                .unwrap_err()
                .contains("ISO")
        );
        assert!(check("quic_burst = 0").unwrap_err().contains("quic_burst"));
        let without_policy = Config::parse(
            "admin_token_file = \"/unused\"\n[xdp]\ninterface = \"eth0\"\ndeny_countries = [\"KP\"]\n",
        )
        .and_then(|c| c.validate())
        .unwrap_err();
        assert!(format!("{without_policy:#}").contains("[geo]"));
    }
}
