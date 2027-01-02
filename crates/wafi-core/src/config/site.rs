//! Sites and their routes: forward auth, header operations, CORS, redirects
//! and rewrites.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use toml::Spanned;
use toml::de::DeValue;

use super::SiteKind;
use super::route::{
    BulkheadConfig, Cache, ClientCertMode, LoadBalancing, Mirror, Retries, RouteCircuit,
    RouteTimeouts,
};
use super::upstream::{Discovery, HealthCheck, UpstreamAuth, UpstreamTls};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Names the site in the security policy, logs, metrics and the admin
    /// API: lower-case letters, digits and `-`, unique. Stays when its
    /// hosts change.
    pub name: String,
    /// Hostnames (exact, lower case). Empty: the default site.
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub kind: SiteKind,
    /// Proxy sites: upstreams for paths without a more specific route.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// Proxy and static sites: path-prefix routes (longest prefix wins).
    #[serde(default)]
    pub routes: Vec<SiteRoute>,
    /// How the site's upstreams compare paths: `sensitive` (default, as
    /// nginx) or `insensitive` (IIS, some Windows and Java servers). Routes,
    /// rewrites, redirects and the policy's `path` conditions follow it.
    #[serde(default)]
    pub path_case: crate::paths::PathCase,
    /// Overrides the global body limit for this site.
    pub max_body_bytes: Option<usize>,
    /// Static sites: the directory served (and for paths without a more
    /// specific route).
    pub root: Option<PathBuf>,
    /// Static files: unknown paths get `index.html` (single-page apps).
    #[serde(default)]
    pub spa: bool,
    /// Compress responses (zstd, br, gzip, as the client accepts) that
    /// arrive uncompressed. Off by default, as in Caddy and nginx: a page
    /// mixing secrets with reflected input can leak through compressed
    /// sizes (BREACH).
    #[serde(default)]
    pub compress: bool,
    /// With `compress`: the levels, and the smallest body worth it.
    pub compression: Option<Compression>,
    /// Proxy and static sites: an HTML file served, to clients that accept
    /// `text/html`, instead of the plain text of a security refusal;
    /// `{{request_id}}` and `{{status}}` are filled in.
    pub refusal_page: Option<PathBuf>,
    /// Proxy and static sites: the same for a 502, 503 or 504 the gateway
    /// made itself (an upstream unreachable or too slow, load shed), never
    /// for an upstream's own response.
    pub error_page: Option<PathBuf>,
    /// Proxy sites: probe every upstream; failing ones get no traffic.
    /// Routes may set their own.
    pub health_check: Option<HealthCheck>,
    /// Proxy sites: instead of the global `[circuit]`; routes may set their
    /// own.
    pub circuit: Option<RouteCircuit>,
    /// Proxy sites: forward gRPC (HTTP/2 to upstreams, streaming both
    /// ways, trailers). Messages are read only by the security policy's
    /// `[sites.<name>.api.grpc]` guard, which gives their text fields to
    /// the WAF; each is limited to `max_body_bytes`.
    #[serde(default)]
    pub grpc: bool,
    /// With `grpc`: also take gRPC-Web (browsers, HTTP/1.1 or later),
    /// inspected and forwarded as gRPC.
    #[serde(default)]
    pub grpc_web: bool,
    /// Proxy and static sites: an external service authorizes every
    /// request first.
    pub forward_auth: Option<ForwardAuth>,
    /// Identity headers (`crate::identity_headers`) a client request keeps
    /// on its way upstream: for a site behind another authenticating proxy
    /// that sets them. Every other identity header is removed, and API
    /// protection does not refuse these.
    #[serde(default)]
    pub trusted_identity_headers: Vec<String>,
    /// Proxy sites: the credentials the gateway presents to the upstreams
    /// (routes may set their own).
    pub upstream_auth: Option<UpstreamAuth>,
    /// Proxy sites: TLS to `https://` upstreams (client certificate,
    /// trusted CAs); routes may set their own.
    pub upstream_tls: Option<UpstreamTls>,
    /// Headers set, added or removed on requests (to upstreams) and
    /// responses; routes add their own.
    #[serde(default)]
    pub headers: HeaderRules,
    /// Cross-origin requests from browsers (CORS).
    pub cors: Option<Cors>,
    /// Redirects, in order; the first that matches answers.
    #[serde(default)]
    pub redirects: Vec<Redirect>,
    /// Path rewrites, in order, before anything else sees the request.
    #[serde(default)]
    pub rewrites: Vec<Rewrite>,
    /// Proxy sites: upstreams from DNS; routes may set their own.
    pub discovery: Option<Discovery>,
    /// Proxy sites: how upstreams are chosen; routes may set their own.
    pub lb: Option<LoadBalancing>,
    /// Proxy sites: when a request goes to another upstream.
    pub retries: Option<Retries>,
    /// Proxy sites: requests copied to a shadow upstream.
    pub mirror: Option<Mirror>,
    /// Proxy sites: instead of the global `[timeouts]`.
    pub timeouts: Option<RouteTimeouts>,
    /// Proxy sites: per-site and per-upstream concurrency bulkhead isolation.
    pub bulkhead: Option<BulkheadConfig>,
    /// Proxy sites: responses kept in memory and served again (RFC 9111).
    pub cache: Option<Cache>,
    /// Ask TLS clients for a certificate (`[client_certs]`): `required`
    /// refuses requests without one.
    pub client_certs: Option<ClientCertMode>,
    /// Make a verified client certificate the request's principal
    /// (`cert:<name>`), unless the request has one already. Needs
    /// `client_certs`.
    #[serde(default)]
    pub client_cert_principal: Option<CertificateName>,
    /// Proxy sites: pass the client certificate to the upstream in
    /// `Client-Cert` and `Client-Cert-Chain` (RFC 9440).
    #[serde(default)]
    pub forward_client_cert: bool,
    /// Proxy sites: pass the `Link` fields of the upstream's 103 Early Hints
    /// on to HTTP/2 and HTTP/3 clients (RFC 8297), so they preload while the
    /// upstream answers.
    #[serde(default)]
    pub early_hints: bool,
    /// What this site's requests are worth when overload protection sheds
    /// (`[edge.overload] shed_low`, `shed_normal`).
    #[serde(default)]
    pub priority: crate::overload::Priority,
    /// Prove to the upstream that requests came through WaFi.
    pub origin_auth: Option<crate::origin::OriginAuthConfig>,
    /// Settings of extension modules in this site (`auth`, `plugins`, ...);
    /// read with [`Config::site_section`].
    #[serde(skip)]
    pub ext: BTreeMap<String, Spanned<DeValue<'static>>>,
}

/// How `compress` encodes (`[sites.<name>.compression]`).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Compression {
    /// Bodies known to be smaller are sent as they are.
    pub min_bytes: u64,
    /// 1 to 9.
    pub gzip_level: u32,
    /// 0 to 11.
    pub brotli_level: u32,
    /// 1 to 19.
    pub zstd_level: i32,
}

impl Default for Compression {
    fn default() -> Self {
        Self {
            min_bytes: 32,
            gzip_level: 6,
            brotli_level: 4,
            zstd_level: 3,
        }
    }
}

/// An authentication service (Authelia, Authentik, oauth2-proxy, ...)
/// asked about every request, as Caddy's `forward_auth`, Traefik's
/// ForwardAuth or nginx's `auth_request`: it gets a GET with the request's
/// headers plus `X-Forwarded-Method`, `-Uri`, `-Host`, `-Proto`, `-For`. A
/// 2xx lets the request through, with `copy_headers` from its answer; any
/// other answer (a login redirect, 401, 403) goes to the client as is.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardAuth {
    pub url: String,
    /// The header of the service's answer naming the caller: the request's
    /// principal (`fwd:<value>`), which API checks, quotas and identity
    /// headers then see. The service is then asked before the API checks.
    #[serde(default)]
    pub principal_header: Option<String>,
    /// The header of the answer listing the principal's scopes, separated by
    /// spaces or commas.
    #[serde(default)]
    pub scopes_header: Option<String>,
    /// Headers of the service's answer passed to the upstream (the
    /// signed-in user, say). Clients cannot send them themselves.
    #[serde(default)]
    pub copy_headers: Vec<String>,
    /// Paths that need no authentication (and their subpaths).
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    #[serde(default = "default_forward_auth_timeout")]
    pub timeout_ms: u64,
}

fn default_forward_auth_timeout() -> u64 {
    5_000
}

/// The name of a client certificate that is the caller's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificateName {
    /// The first URI subjectAltName (a SPIFFE ID, say).
    SanUri,
    /// The first DNS subjectAltName.
    SanDns,
    /// The first email subjectAltName.
    SanEmail,
    /// The subject, as `CN=..., O=...`.
    Subject,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteRoute {
    /// A path prefix: the longest that a request's path (normalized) is
    /// one of or below serves it.
    pub path: String,
    /// What serves it: `proxy` (its `upstreams`), `static` (its `root`), or
    /// a kind a module adds (`llm`), which serves the paths below `path`
    /// (with `strip_prefix`, without it). Default: `proxy` with upstreams,
    /// `static` with a root, else the site's kind.
    #[serde(default)]
    pub kind: SiteKind,
    /// Upstream servers, or
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// a directory of files.
    pub root: Option<PathBuf>,
    /// Take `path` off the request path before proxying (`/api/users` ->
    /// `/users`), as Caddy's `handle_path`; the upstream gets the prefix in
    /// `X-Forwarded-Prefix`. Files routes always strip it.
    #[serde(default)]
    pub strip_prefix: bool,
    /// Instead of the site's `upstream_auth`.
    pub upstream_auth: Option<UpstreamAuth>,
    /// Instead of the site's `upstream_tls`.
    pub upstream_tls: Option<UpstreamTls>,
    /// After the site's.
    #[serde(default)]
    pub headers: HeaderRules,
    /// Instead of the site's.
    pub discovery: Option<Discovery>,
    /// Instead of the site's.
    pub lb: Option<LoadBalancing>,
    pub retries: Option<Retries>,
    /// Instead of the site's.
    pub priority: Option<crate::overload::Priority>,
    /// Instead of the site's `max_body_bytes`, for this route's requests.
    pub max_body_bytes: Option<usize>,
    /// Instead of the site's.
    pub mirror: Option<Mirror>,
    pub timeouts: Option<RouteTimeouts>,
    /// Instead of the site's `health_check`.
    pub health_check: Option<HealthCheck>,
    /// Over the site's `circuit` and `[circuit]`.
    pub circuit: Option<RouteCircuit>,
    /// Instead of the site's `bulkhead`.
    pub bulkhead: Option<BulkheadConfig>,
    /// Settings of extension modules in this route (`plugins`); read with
    /// [`Config::route_section`].
    #[serde(skip)]
    pub ext: BTreeMap<String, Spanned<DeValue<'static>>>,
}

impl SiteRoute {
    /// The route's kind in a site of `site_kind`.
    pub fn kind_in<'a>(&'a self, site_kind: &'a str) -> &'a str {
        if !self.kind.0.is_empty() {
            self.kind.as_str()
        } else if !self.upstreams.is_empty() {
            SiteKind::PROXY
        } else if self.root.is_some() {
            SiteKind::STATIC
        } else {
            site_kind
        }
    }
}

/// A site's `name`: lower-case letters, digits and `-`, not starting with
/// `-`.
pub fn valid_site_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b[0] != b'-'
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Header changes: `set` replaces, `add` appends, `default` sets when
/// absent, `remove` deletes. Values may hold placeholders: `{client_ip}`,
/// `{host}`, `{method}`, `{path}`, `{query}`, `{uri}`, `{scheme}`,
/// `{request_id}`, `{trace_id}`, `{principal}`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HeaderOps {
    #[serde(default)]
    pub set: BTreeMap<String, String>,
    #[serde(default)]
    pub add: BTreeMap<String, String>,
    #[serde(default)]
    pub default: BTreeMap<String, String>,
    #[serde(default)]
    pub remove: Vec<String>,
}

impl HeaderOps {
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
            && self.add.is_empty()
            && self.default.is_empty()
            && self.remove.is_empty()
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HeaderRules {
    /// Proxy sites: on the request to the upstream.
    #[serde(default)]
    pub request: HeaderOps,
    /// On the response to the client (refusals included).
    #[serde(default)]
    pub response: HeaderOps,
}

/// CORS (the Fetch standard): preflights answered by the gateway, and the
/// `Access-Control-*` headers on responses to allowed origins.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cors {
    /// `https://app.example.com`, `https://*.example.com` (any subdomain),
    /// or `*`.
    pub allow_origins: Vec<String>,
    #[serde(default = "default_cors_methods")]
    pub allow_methods: Vec<String>,
    /// Request headers allowed; `*` (the default) allows those a preflight
    /// asks for.
    #[serde(default = "default_cors_headers")]
    pub allow_headers: Vec<String>,
    /// Response headers scripts may read.
    #[serde(default)]
    pub expose_headers: Vec<String>,
    /// Cookies and credentials (not with `*` origins).
    #[serde(default)]
    pub allow_credentials: bool,
    /// How long browsers keep a preflight's answer.
    #[serde(default = "default_cors_max_age")]
    pub max_age_secs: u64,
}

fn default_cors_methods() -> Vec<String> {
    ["GET", "HEAD", "POST"].map(String::from).to_vec()
}

fn default_cors_headers() -> Vec<String> {
    vec!["*".into()]
}

fn default_cors_max_age() -> u64 {
    600
}

/// Which request paths a redirect or rewrite applies to: `path` (exact,
/// or a prefix ending in `*`) or `regex` (captures as `$1`...).
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    pub path: Option<String>,
    pub regex: Option<String>,
    /// Where to: a path or an absolute URL, with `$1`... and placeholders
    /// (`{path}`, `{query}`, `{uri}`, `{host}`). The query is kept unless
    /// `to` has one.
    pub to: String,
    /// 301, 302 (default), 303, 307 or 308.
    #[serde(default = "default_redirect_status")]
    pub status: u16,
}

fn default_redirect_status() -> u16 {
    302
}

/// An internal rewrite of the path (and query): the request goes on as if
/// it had been for `to`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    pub path: Option<String>,
    pub regex: Option<String>,
    pub to: String,
}
