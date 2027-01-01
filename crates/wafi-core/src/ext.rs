//! The extension API. The core serves `proxy` and `static` sites behind the
//! edge guard (bans, policy rules, rate limits, WAF); extensions, compiled
//! in, add:
//!
//! * site and route kinds (the LLM API) with their own handler and error
//!   format;
//! * authentication of requests ([`Authenticator`]);
//! * request and response filters ([`Filter`], e.g. proxy-wasm plugins);
//! * configuration keys, `[[sites]]` keys and security policy sections of
//!   their own;
//! * admin routes, background tasks, metrics and commands.
//!
//! The core fixes the order, so an extension cannot skip a security stage:
//!
//! 1. connection limits, bans (XDP, before TLS), TLS;
//! 2. host checks, policy rules and bans, the per-address budget;
//! 3. authentication (local checks: keys, JWTs; failures count toward
//!    lockouts and automatic bans);
//! 4. WAF on the request line and headers;
//! 5. `forward_auth` (an external service, so after the WAF);
//! 6. request filters;
//! 7. the site: proxy, files, or an extension's handler (WAF on the body);
//! 8. response filters.
//!
//! A product (wafi-gateway, wafi-edge) [`install`]s the modules it
//! includes before loading its configuration.

use std::any::Any;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use wafi_common::future::BoxFuture;
use wafi_http::router::Request;
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::{HeaderValue, StatusCode, header};

use crate::App;
use crate::config::Config;
use crate::reqlog::RequestRecord;
use crate::security::RequestContext;
use crate::security::policy::Policy;
use crate::sites::Site;

/// What a module contributes before anything runs: its configuration,
/// policy sections and commands. Static; [`Module::start`] builds the
/// running [`Extension`].
pub trait Module: Sync + Send + 'static {
    fn name(&self) -> &'static str;
    /// Top-level configuration keys it owns (`keys_file`, `models`, ...).
    fn config_keys(&self) -> &'static [&'static str] {
        &[]
    }
    /// Keys it owns in `[[sites]]` tables (`auth`, `plugins`, ...).
    fn site_keys(&self) -> &'static [&'static str] {
        &[]
    }
    /// Keys it owns in `[[sites.routes]]` tables.
    fn route_keys(&self) -> &'static [&'static str] {
        &[]
    }
    /// Site kinds it serves (`llm`, ...).
    fn site_kinds(&self) -> &'static [&'static str] {
        &[]
    }
    /// Security policy sections it owns (`llm`, ...).
    fn policy_sections(&self) -> &'static [&'static str] {
        &[]
    }
    /// Compile one of its policy sections; done on every policy (re)load.
    fn compile_policy(&self, section: &str, _value: toml::Value) -> anyhow::Result<PolicyPart> {
        anyhow::bail!("{} does not compile policy section {section}", self.name())
    }
    /// Check its configuration (when loading it, and for `check`).
    fn validate(&self, _config: &Config) -> anyhow::Result<()> {
        Ok(())
    }
    /// What `check` reports about it (secrets and files read, as when
    /// serving).
    fn check(&self, _config: &Config, _policy: &Policy) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    /// Start it for a running gateway.
    fn start(&self, app: &Arc<App>) -> anyhow::Result<Arc<dyn Extension>>;
    /// A command of its own (`keys`, `guard`, ...).
    fn command(&self) -> Option<wafi_common::cli::Command> {
        None
    }
    fn run_command<'a>(
        &'a self,
        _matches: &'a wafi_common::cli::Matches,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async { anyhow::bail!("no such command") })
    }
}

/// A compiled policy section, found again with [`Policy::part`].
pub type PolicyPart = Arc<dyn Any + Send + Sync>;

/// A running extension.
pub trait Extension: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    /// The handler of one of its site kinds.
    fn site_handler(&self, _kind: &str) -> Option<Arc<dyn SiteHandler>> {
        None
    }
    fn authenticator(&self) -> Option<Arc<dyn Authenticator>> {
        None
    }
    /// Filters for a site, in order.
    fn filters(&self, _site: &Site) -> anyhow::Result<Vec<Arc<dyn Filter>>> {
        Ok(Vec::new())
    }
    /// Filters for the route `path` of a site, when the route names its own:
    /// they run instead of the site's ([`Extension::filters`]).
    fn route_filters(
        &self,
        _site: &Site,
        _path: &str,
    ) -> anyhow::Result<Option<Vec<Arc<dyn Filter>>>> {
        Ok(None)
    }
    /// Stream filters for a TCP listener, in order.
    fn stream_filters(
        &self,
        _tcp: &crate::config::TcpProxy,
    ) -> anyhow::Result<Vec<Arc<dyn StreamFilter>>> {
        Ok(Vec::new())
    }
    /// Routes on the admin listener (behind its token).
    fn admin_routes(&self) -> Option<wafi_http::router::Router> {
        None
    }
    /// Signs operators in to the admin API (`[admin_auth]`).
    fn admin_authenticator(&self) -> Option<Arc<dyn crate::admin_auth::AdminAuthenticator>> {
        None
    }
    /// Background work (started once the gateway serves).
    fn spawn_tasks(&self) {}
    /// Called before metrics are rendered (to refresh gauges).
    fn before_metrics(&self) {}
}

/// Serves the sites and routes of an extension's kind.
pub trait SiteHandler: Send + Sync + 'static {
    /// A request that passed the edge guard and authentication. On a route
    /// with `strip_prefix`, its path is below the route's prefix with the
    /// prefix taken off (the URI the edge guard saw is the request's
    /// [`crate::sites::RoutedUri`]).
    fn handle(&self, site: Arc<Site>, req: Request) -> BoxFuture<'static, Response>;
    /// Whether [`SiteHandler::handle`] runs the WAF's body phase of `req`
    /// itself, on the body it reads. Where it does not, the gateway judges
    /// the request before calling it: CRS checks the query in that phase.
    fn inspects_body(&self, _req: &Request) -> bool {
        false
    }
    /// Every request must be authenticated (except `public_paths`).
    fn requires_auth(&self) -> bool {
        false
    }
    /// Paths open without authentication (exact, normalized; on a route
    /// with `strip_prefix`, without the prefix).
    fn public_paths(&self) -> &[&str] {
        &[]
    }
    /// A refusal in the site's format.
    fn error_response(&self, error: &ErrorInfo<'_>) -> Response {
        text_error(error)
    }
    /// A request refused before it reached [`SiteHandler::handle`] (its
    /// log record is written by the core).
    fn refused(&self, _record: &RequestRecord) {}
}

/// A refusal, for the site to render.
#[derive(Clone, Debug)]
pub struct ErrorInfo<'a> {
    pub status: StatusCode,
    pub category: Category,
    /// Machine-readable reason (`ip_rate_limit`, `invalid_api_key`, ...).
    pub code: &'a str,
    pub message: &'a str,
    pub retry_after: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    /// Refused by policy, the WAF, or for a malformed request.
    Blocked,
    /// No or invalid credentials.
    Unauthenticated,
    RateLimited,
    /// A dependency (an identity provider, say) is down.
    Unavailable,
}

/// Plain-text refusals (web sites).
pub fn text_error(error: &ErrorInfo<'_>) -> Response {
    (
        error.status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        error.message.to_string(),
    )
        .into_response()
}

/// A site's refusal with `Retry-After` when it has one.
pub fn render_error(handler: Option<&dyn SiteHandler>, error: &ErrorInfo<'_>) -> Response {
    let mut response = match handler {
        Some(h) => h.error_response(error),
        None => text_error(error),
    };
    if let Some(seconds) = error.retry_after
        && let Ok(v) = HeaderValue::from_str(&seconds.to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, v);
    }
    response
}

/// Which credential transport an [`Authenticator`] verified for a [`Principal`].
///
/// Carried separately from JWT `claims` so callers cannot spoof it and so
/// OpenAPI `security` branches can verify both scheme kind and scopes on the
/// same branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifiedAuthMethod {
    /// API key verified via a request header (e.g. `api-key`).
    ApiKeyHeader,
    /// API key verified via `Authorization: Bearer <key>`.
    ApiKeyBearer,
    /// OAuth 2.0 / OIDC bearer token verified via `Authorization: Bearer <jwt>`.
    OAuth2Bearer,
    /// A browser session from a site's OpenID Connect sign-in.
    Session,
    /// A verified client certificate (`client_cert_principal`).
    ClientCertificate,
    /// Other authenticator-verified scheme (e.g. forward-auth).
    Other,
}

/// Who made a request, set by an [`Authenticator`] as a request extension.
#[derive(Clone)]
pub struct Principal {
    /// Stable ID: an API key's ID, or `provider:subject`.
    pub id: String,
    /// For logs: a key's name, a user name or e-mail.
    pub name: String,
    /// Verified scopes and roles granted to this caller (used by API contract
    /// BFLA scope checks and `x-wafi-bind-bypass-scopes`).
    pub scopes: Vec<String>,
    /// Verified scalar identity claims (e.g. `sub`, `tid`, `org`, `tenant_id`)
    /// used by API contract `x-wafi-bind: "claim:<name>"` 1-shot BOLA checks.
    pub claims: BTreeMap<String, String>,
    /// Credential scheme verified by the authenticator, if known.
    pub auth_method: Option<VerifiedAuthMethod>,
    /// The authenticator's own record (an API key's quotas, say).
    pub data: Arc<dyn Any + Send + Sync>,
}

impl Principal {
    pub fn data<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.data.downcast_ref()
    }
}

impl std::fmt::Debug for Principal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Principal")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish()
    }
}

/// Headers naming the principal to upstreams; only the gateway sets them
/// (clients' are removed from every request).
pub const PRINCIPAL_HEADER: &str = "x-wafi-principal";
pub const PRINCIPAL_NAME_HEADER: &str = "x-wafi-principal-name";

pub enum AuthOutcome {
    /// The site does not authenticate this request.
    Skip,
    Allow(Principal),
    Deny(AuthDenial),
    /// The authenticator answers the request itself (a browser sign-in's
    /// redirects and callback).
    Respond(Box<wafi_http::router::Response>),
}

pub struct AuthDenial {
    pub status: StatusCode,
    pub category: Category,
    pub code: &'static str,
    pub message: &'static str,
    pub retry_after: Option<u64>,
    /// The client's fault (bad credentials): audited and counted toward an
    /// automatic ban. Not when the identity provider is down.
    pub strike: bool,
}

/// Authenticates requests before the WAF looks at them.
pub trait Authenticator: Send + Sync + 'static {
    /// Whether the site's own configuration asks for authentication (sites
    /// whose kind requires it are asked regardless). Checked first, so
    /// sites without it pay nothing.
    fn covers(&self, _site: &Site) -> bool {
        true
    }

    /// `required`: the kind of the request's route (or site) needs a
    /// principal, whatever the site's own configuration says. The
    /// authenticator decides for other requests from the site's
    /// configuration.
    fn authenticate<'a>(
        &'a self,
        site: &'a Site,
        required: bool,
        ctx: &'a RequestContext,
        req: &'a mut Request,
    ) -> BoxFuture<'a, AuthOutcome>;
}

/// A request and response filter (a plugin).
pub trait Filter: Send + Sync + 'static {
    fn name(&self) -> &str;
    /// Wants the request body (buffered, up to the site's limit).
    fn wants_request_body(&self) -> bool {
        false
    }
    /// Wants the response body, chunk by chunk as it streams
    /// ([`FilterStream::response_body`]).
    fn wants_response_body(&self) -> bool {
        false
    }
    /// One request's passage through the filter.
    fn begin(&self, ctx: &FilterContext) -> anyhow::Result<Box<dyn FilterStream>>;
}

/// What a filter knows about a request besides its headers.
#[derive(Clone, Debug)]
pub struct FilterContext {
    pub request_id: String,
    pub client: std::net::SocketAddr,
    pub site: String,
    pub principal: Option<String>,
    /// The site's body limit.
    pub max_body_bytes: usize,
    /// `https` or `http`.
    pub scheme: &'static str,
}

/// Set on `parts.extensions` during [`FilterStream::request`] so filters that
/// do not buffer the request body still know accurately whether the incoming
/// stream carries a body (including HTTP/2 & HTTP/3 streams without
/// `Content-Length`).
#[derive(Clone, Copy, Debug)]
pub struct RequestHasBody(pub bool);

/// A filter's view of one request; dropped when the request ends.
pub trait FilterStream: Send {
    /// Before the site: may change the request, or answer it.
    fn request<'a>(
        &'a mut self,
        parts: &'a mut wafi_http_types::request::Parts,
        body: Option<&'a mut Bytes>,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>>;
    /// After the site, its status and headers: may change them, or
    /// replace the response.
    fn response<'a>(
        &'a mut self,
        parts: &'a mut wafi_http_types::response::Parts,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>>;
    /// The response body as it streams (filters that want it): a chunk in,
    /// what to send on now out. A filter holding data back returns nothing
    /// and everything it held by the call with `end` (whose chunk may be
    /// empty). An error aborts the response: its headers are already sent.
    fn response_body(&mut self, chunk: Bytes, _end: bool) -> BoxFuture<'_, anyhow::Result<Bytes>> {
        Box::pin(async move { Ok(chunk) })
    }
    /// The response's trailers, after the end of its body (filters that
    /// want the body; only when it has trailers).
    fn response_trailers<'a>(
        &'a mut self,
        _trailers: &'a mut wafi_http_types::HeaderMap,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// A filter of TCP connections (a layer-4 plugin).
pub trait StreamFilter: Send + Sync + 'static {
    fn name(&self) -> &str;
    /// One connection's passage through the filter.
    fn begin(&self, ctx: &StreamContext) -> anyhow::Result<Box<dyn StreamSession>>;
}

/// What a stream filter knows about a connection.
#[derive(Clone, Debug)]
pub struct StreamContext {
    /// The TCP listener's name.
    pub listener: String,
    pub client: std::net::SocketAddr,
    /// The address the client connected to.
    pub local: std::net::SocketAddr,
    /// The name the client asked for (TLS SNI), when known.
    pub server_name: Option<String>,
}

/// Data a stream filter lets through, and whether to close the connection.
pub struct StreamOut {
    pub data: Bytes,
    pub close: bool,
}

impl StreamOut {
    pub fn pass(data: Bytes) -> Self {
        Self { data, close: false }
    }
}

/// A filter's view of one connection; dropped when it closes.
pub trait StreamSession: Send {
    /// A new connection: false refuses it.
    fn connect(&mut self) -> BoxFuture<'_, anyhow::Result<bool>>;
    /// Data from the client (`end`: it closed its side); what goes on to
    /// the upstream now. A filter holding data back returns nothing.
    fn downstream(&mut self, data: Bytes, end: bool) -> BoxFuture<'_, anyhow::Result<StreamOut>>;
    /// Data from the upstream; what goes on to the client now.
    fn upstream(&mut self, data: Bytes, end: bool) -> BoxFuture<'_, anyhow::Result<StreamOut>>;
}

/// The product: its modules and defaults.
pub struct Product {
    /// `wafi-gateway`, `wafi-edge`.
    pub name: &'static str,
    pub about: &'static str,
    pub modules: Vec<&'static dyn Module>,
    /// Kind of sites that do not name one.
    pub default_kind: &'static str,
    /// Without any `[[sites]]`: one catch-all site of the default kind.
    pub implicit_site: bool,
}

static PRODUCT: OnceLock<Product> = OnceLock::new();

static RELEASE_MEMORY: OnceLock<fn()> = OnceLock::new();

/// Register how to hand freed memory back to the system: the binary owns the
/// global allocator, the core does not. Later calls are ignored.
pub fn set_memory_release(release: fn()) {
    let _ = RELEASE_MEMORY.set(release);
}

/// Hand freed memory back to the system, after work that freed much of it on
/// threads now gone (loading WAF rules prepares them on several threads,
/// whose freed scratch memory the allocator otherwise keeps). Does nothing
/// unless the binary registered a way ([`set_memory_release`]).
pub fn release_memory() {
    if let Some(release) = RELEASE_MEMORY.get() {
        release();
    }
}

/// When the memory of a dropped value is released, after it: once what else
/// is being dropped with it is gone, and again once the runtime's idle
/// blocking thread that built it (10 s) has exited, which leaves its freed
/// pages to be collected.
const RELEASE_AFTER: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(15)];

/// [`release_memory`] a while after it is dropped. As the last field of a
/// value that holds much memory and is replaced as a whole (a rule set, which
/// each thread keeps until it next reads the current one), it hands that
/// memory back when the last holder lets go, whichever thread that is.
pub(crate) struct ReleaseOnDrop;

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        /// One thread waits at a time; it releases for every drop before it.
        static PENDING: AtomicBool = AtomicBool::new(false);
        if RELEASE_MEMORY.get().is_none() || PENDING.swap(true, Ordering::AcqRel) {
            return;
        }
        let spawned = std::thread::Builder::new()
            .name("memory-release".into())
            .spawn(|| {
                let mut waited = Duration::ZERO;
                for at in RELEASE_AFTER {
                    std::thread::sleep(at - waited);
                    waited = at;
                    // A drop from here on starts a thread of its own.
                    PENDING.store(false, Ordering::Release);
                    release_memory();
                }
            });
        if spawned.is_err() {
            PENDING.store(false, Ordering::Release);
        }
    }
}

/// Register the product's modules (once, before loading configuration).
/// Later calls are ignored.
pub fn install(product: Product) {
    let _ = PRODUCT.set(product);
}

/// The installed product; the bare core when none was.
pub fn product() -> &'static Product {
    PRODUCT.get_or_init(|| Product {
        name: "wafi-core",
        about: "WaFi Gateway core",
        modules: Vec::new(),
        default_kind: crate::config::SiteKind::PROXY,
        implicit_site: false,
    })
}

pub fn modules() -> &'static [&'static dyn Module] {
    &product().modules
}

/// The site kinds served: the core's and the modules'.
pub fn known_kinds() -> Vec<&'static str> {
    let mut kinds = vec![
        crate::config::SiteKind::PROXY,
        crate::config::SiteKind::STATIC,
        crate::config::SiteKind::TAP,
    ];
    for m in modules() {
        kinds.extend(m.site_kinds());
    }
    kinds
}

/// A site's filter chain, and those of its routes that name their own.
struct SiteFilters {
    site: Vec<Arc<dyn Filter>>,
    /// By index in [`Site::routes`].
    routes: Vec<Option<Vec<Arc<dyn Filter>>>>,
}

fn site_filters(
    extensions: &[Arc<dyn Extension>],
    site: &Site,
) -> anyhow::Result<Option<SiteFilters>> {
    let mut chain = Vec::new();
    for ext in extensions {
        chain.extend(ext.filters(site)?);
    }
    let mut routes = Vec::with_capacity(site.routes.len());
    for route in &site.routes {
        let mut own = Vec::new();
        let mut overridden = false;
        if let Some(path) = &route.scope.route {
            for ext in extensions {
                match ext.route_filters(site, path)? {
                    Some(filters) => {
                        overridden = true;
                        own.extend(filters);
                    }
                    None => own.extend(ext.filters(site)?),
                }
            }
        }
        routes.push(overridden.then_some(own));
    }
    let any = !chain.is_empty() || routes.iter().flatten().any(|c| !c.is_empty());
    Ok(any.then_some(SiteFilters {
        site: chain,
        routes,
    }))
}

/// A running gateway: the core and its extensions.
pub struct Gateway {
    pub app: Arc<App>,
    pub extensions: Vec<Arc<dyn Extension>>,
    handlers: HashMap<String, Arc<dyn SiteHandler>>,
    authenticator: Option<Arc<dyn Authenticator>>,
    filters: HashMap<String, SiteFilters>,
    stream_filters: HashMap<String, Vec<Arc<dyn StreamFilter>>>,
}

impl Gateway {
    /// Start the installed product's modules.
    pub fn start(app: Arc<App>) -> anyhow::Result<Arc<Self>> {
        let extensions = modules()
            .iter()
            .map(|m| m.start(&app))
            .collect::<anyhow::Result<Vec<_>>>()?;
        Self::new(app, extensions)
    }

    /// A gateway with these extensions (tests, embedding).
    pub fn new(app: Arc<App>, extensions: Vec<Arc<dyn Extension>>) -> anyhow::Result<Arc<Self>> {
        let mut handlers = HashMap::new();
        let mut authenticator = None;
        for ext in &extensions {
            if let Some(a) = ext.authenticator() {
                anyhow::ensure!(
                    authenticator.is_none(),
                    "two extensions authenticate requests"
                );
                authenticator = Some(a);
            }
        }
        let mut filters = HashMap::new();
        for site in app.sites.all() {
            let kinds = std::iter::once(&site.kind).chain(site.routes.iter().map(|r| &r.kind));
            for kind in kinds.map(crate::config::SiteKind::as_str) {
                if kind == crate::config::SiteKind::PROXY
                    || kind == crate::config::SiteKind::STATIC
                    || kind == crate::config::SiteKind::TAP
                    || handlers.contains_key(kind)
                {
                    continue;
                }
                let handler = extensions
                    .iter()
                    .find_map(|e| e.site_handler(kind))
                    .ok_or_else(|| anyhow::anyhow!("no extension serves {kind} sites or routes"))?;
                anyhow::ensure!(
                    !handler.requires_auth() || authenticator.is_some(),
                    "{kind} sites and routes need an authentication extension"
                );
                handlers.insert(kind.to_string(), handler);
            }
            if let Some(chains) = site_filters(&extensions, &site)? {
                filters.insert(site.name.clone(), chains);
            }
        }
        let mut stream_filters = HashMap::new();
        for tcp in &app.config.tcp {
            let mut chain = Vec::new();
            for ext in &extensions {
                chain.extend(ext.stream_filters(tcp)?);
            }
            anyhow::ensure!(
                chain.len() == tcp.plugins.len(),
                "tcp {}: its plugins need the wasm module",
                tcp.name
            );
            stream_filters.insert(tcp.name.clone(), chain);
        }
        Ok(Arc::new(Self {
            app,
            extensions,
            handlers,
            authenticator,
            filters,
            stream_filters,
        }))
    }

    /// The module's handler serving a route of a site (the site's own
    /// without one); None for proxy and files.
    #[inline]
    pub fn handler(
        &self,
        site: &Site,
        route: crate::sites::RouteMatch,
    ) -> Option<&Arc<dyn SiteHandler>> {
        if self.handlers.is_empty() {
            return None;
        }
        self.handlers.get(site.kind_of(route).as_str())
    }

    pub fn authenticator(&self) -> Option<&Arc<dyn Authenticator>> {
        self.authenticator.as_ref()
    }

    /// The filters of a route resolved: its own, or the site's.
    pub fn filters(&self, site: &Site, route: crate::sites::RouteMatch) -> &[Arc<dyn Filter>] {
        let Some(chains) = self.filters.get(&site.name) else {
            return &[];
        };
        route
            .0
            .and_then(|i| chains.routes.get(i))
            .and_then(Option::as_ref)
            .unwrap_or(&chains.site)
    }

    pub fn stream_filters(&self, listener: &str) -> &[Arc<dyn StreamFilter>] {
        self.stream_filters.get(listener).map_or(&[], Vec::as_slice)
    }

    /// The core's and the extensions' background work.
    pub fn spawn_tasks(&self) {
        self.app.spawn_maintenance();
        for ext in &self.extensions {
            ext.spawn_tasks();
        }
    }

    /// Prometheus text for `/metrics`.
    pub fn render_metrics(&self) -> String {
        for ext in &self.extensions {
            ext.before_metrics();
        }
        let mut out = self.app.metrics.render();
        if let Some(xdp) = &self.app.config.xdp {
            out.push_str(&crate::xdp::metrics(&xdp.stats_file));
        }
        out
    }
}
