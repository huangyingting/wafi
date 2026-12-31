//! Reverse proxy for `kind = "proxy"` sites (the Caddy `reverse_proxy`
//! replacement): per-site WAF and body limit, `X-Forwarded-*`, round-robin
//! with passive health, streaming in both directions, WebSocket upgrades.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::time::timeout;
use wafi_http::Body;
use wafi_http::router::Request;
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::body::util::BodyExt;
use wafi_http_types::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};

use crate::App;
use crate::reqlog::RequestRecord;
use crate::scope::ScopeKey;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::sites::{ProxyRoute, RouteMatch, Site};
use crate::waf::{Mode, RequestHead};

/// Connection-scoped headers that must not be forwarded (RFC 9110 §7.6.1).
pub(crate) const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
/// Client-supplied forwarding headers are replaced, never trusted.
#[cfg(test)]
const FORWARDING: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-prefix",
    "x-real-ip",
    // Frameworks that trust the gateway as a proxy build URLs from these
    // (Symfony, Laravel, Spring, ASP.NET): from a client, they would poison
    // cached pages and redirects.
    "x-forwarded-port",
    "x-forwarded-scheme",
    "x-forwarded-ssl",
    "x-forwarded-server",
    "x-url-scheme",
    "front-end-https",
    // Rewrite the path the application routes on (IIS, Symfony, Zend), past
    // the path the gateway's rules saw.
    "x-original-url",
    "x-rewrite-url",
    // The client certificate comes from the gateway (RFC 9440), if at all,
    // never from the client, under any of the names servers read it from.
    "client-cert",
    "client-cert-chain",
    "x-forwarded-client-cert",
    "x-ssl-client-cert",
    "x-client-cert",
    "ssl-client-cert",
];

/// Tell the upstream which prefix a route took off the path.
fn forwarded_prefix(headers: &mut HeaderMap, stripped: Option<&str>) {
    if let Some(v) = stripped.and_then(|p| HeaderValue::from_str(p).ok()) {
        headers.insert(HeaderName::from_static("x-forwarded-prefix"), v);
    }
}

fn status(code: StatusCode, text: &'static str) -> Response {
    (
        code,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text,
    )
        .into_response()
}

fn shed_503(retry_after_secs: u64, text: &'static str) -> Response {
    let mut resp = status(StatusCode::SERVICE_UNAVAILABLE, text);
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

#[inline]
fn is_rss_shed_exempt(method: &wafi_http_types::Method, site: &Site, path: &str) -> bool {
    if !matches!(
        *method,
        wafi_http_types::Method::GET | wafi_http_types::Method::HEAD
    ) {
        return false;
    }
    matches!(
        path,
        "/health" | "/healthz" | "/livez" | "/ready" | "/readyz"
    ) || site
        .health_check
        .as_ref()
        .is_some_and(|hc| hc.path != "/" && hc.path == path)
}

/// Centralized RSS hard-pressure admission guard invoked before `forward_auth`,
/// custom handlers, caching, filters, or upstream proxying.
#[inline]
pub(crate) fn check_rss_shed(app: &App, site: &Site, req: &Request) -> Option<Response> {
    if !app.rss_guard.is_overloaded() {
        return None;
    }
    if is_rss_shed_exempt(req.method(), site, req.uri().path()) {
        return None;
    }
    app.rss_guard.record_shed();
    app.metrics
        .bulkhead_rejected
        .with_label_values(&[site.name.as_str(), "rss_hard"])
        .inc();
    if crate::grpc::is_grpc(req.headers()) {
        return Some(crate::grpc::error(
            crate::grpc::code::RESOURCE_EXHAUSTED,
            "gateway under memory pressure",
        ));
    }
    Some(shed_503(5, "gateway under memory pressure"))
}

/// Whether `name` (lowercase ASCII from `HeaderName::as_str()`) is nominated
/// in any `Connection` header of `headers`.
fn connection_lists(headers: &HeaderMap, name: &str) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case(name))
}

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

#[inline]
fn is_hop_by_hop(n: &str) -> bool {
    match n.as_bytes().first().copied() {
        Some(b'c') => n == "connection",
        Some(b'k') => n == "keep-alive",
        Some(b'p') => matches!(
            n,
            "proxy-authenticate" | "proxy-authorization" | "proxy-connection"
        ),
        Some(b't') => matches!(n, "te" | "trailer" | "transfer-encoding"),
        Some(b'u') => n == "upgrade",
        _ => false,
    }
}

#[inline]
fn is_forwarding(n: &str) -> bool {
    match n.as_bytes().first().copied() {
        Some(b'x') => matches!(
            n,
            "x-forwarded-for"
                | "x-forwarded-proto"
                | "x-forwarded-host"
                | "x-forwarded-prefix"
                | "x-real-ip"
                | "x-forwarded-port"
                | "x-forwarded-scheme"
                | "x-forwarded-ssl"
                | "x-forwarded-server"
                | "x-url-scheme"
                | "x-original-url"
                | "x-rewrite-url"
                | "x-forwarded-client-cert"
                | "x-ssl-client-cert"
                | "x-client-cert"
        ),
        Some(b'c') => matches!(n, "client-cert" | "client-cert-chain"),
        Some(b'f') => matches!(n, "forwarded" | "front-end-https"),
        Some(b's') => n == "ssl-client-cert",
        _ => false,
    }
}

#[inline]
fn is_protected_from_connection_list(n: &str) -> bool {
    matches!(
        n,
        "host"
            | "content-length"
            | "content-type"
            | "content-encoding"
            | "content-range"
            | "transfer-encoding"
            | "x-forwarded-for"
            | "x-forwarded-proto"
            | "x-wafi-principal"
            | "x-wafi-principal-name"
    )
}

pub(crate) use crate::waf::WafWireHeaders;

#[inline]
fn has_connection_extras(headers: &HeaderMap) -> bool {
    headers.contains_key(header::CONNECTION)
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| {
                let t = t.trim();
                // `close` is a connection option (RFC 9112 §9.6), not a
                // header it nominates.
                !t.is_empty()
                    && !t.eq_ignore_ascii_case("close")
                    && !HOP_BY_HOP.iter().any(|h| t.eq_ignore_ascii_case(h))
            })
}

/// Strip at dispatch ingress what a client must not pass upstream: headers
/// it nominated in `Connection` ([`strip_client_connection_headers`]) and
/// the identity headers the site does not trust
/// ([`crate::identity_headers`]), on every HTTP version and WebSocket
/// upgrades, before `forward_auth`, plugins and `upstream_auth` add theirs.
/// Request trailers lose the same names ([`strip_client_trailers`]).
/// A [`WafWireHeaders`] snapshot is kept beforehand whenever deferred WAF
/// body or response inspection still needs the original wire headers.
pub(crate) fn strip_client_headers_for_dispatch(
    req: &mut Request,
    site: &Arc<Site>,
    preserve_for_waf: impl FnOnce(&Request) -> bool,
) {
    strip_client_trailers(req, site);
    let extras = has_connection_extras(req.headers());
    let identity =
        crate::identity_headers::any_untrusted(req.headers(), &site.trusted_identity_headers);
    if !extras && !identity {
        return;
    }
    if req.extensions().get::<WafWireHeaders>().is_none() && preserve_for_waf(req) {
        let wire = req.headers().clone();
        req.extensions_mut().insert(WafWireHeaders(wire));
    }
    if extras {
        strip_client_connection_headers(req.headers_mut());
    }
    if identity {
        crate::identity_headers::strip_untrusted(req.headers_mut(), &site.trusted_identity_headers);
    }
}

/// Trailers follow the body, so they are filtered as it is read: the
/// untrusted identity names and what `forward_auth` sets. HTTP/2 passes
/// trailers on; HTTP/3 drops them today and is filtered all the same; an
/// HTTP/1.1 body yields none.
fn strip_client_trailers(req: &mut Request, site: &Arc<Site>) {
    use wafi_http_types::Version;
    use wafi_http_types::body::Body as _;
    if !matches!(req.version(), Version::HTTP_2 | Version::HTTP_3) || req.body().is_end_stream() {
        return;
    }
    let site = Arc::clone(site);
    let body = std::mem::take(req.body_mut());
    *req.body_mut() = body.map_trailers(move |trailers| {
        crate::identity_headers::strip_untrusted(trailers, &site.trusted_identity_headers);
        if let Some(auth) = &site.forward_auth {
            crate::forward_auth::strip_identity(auth, trailers);
        }
    });
}

/// Strip client-nominated hop-by-hop headers listed in `Connection` at ingress,
/// *before* `forward_auth` or WASM request filters inject trusted headers. This
/// prevents a client from sending `Connection: X-Auth-User` to make the
/// outbound proxy strip gateway-injected identity headers or `Content-Type`.
/// Preserves `Connection: upgrade` when the client requested an upgrade.
pub(crate) fn strip_client_connection_headers(headers: &mut HeaderMap) {
    if !has_connection_extras(headers) {
        return;
    }
    let mut keep_upgrade = false;
    let mut to_remove: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(header::CONNECTION) {
        let Ok(s) = val.to_str() else { continue };
        for token in s.split(',') {
            let t = token.trim();
            if t.is_empty() {
                continue;
            }
            if t.eq_ignore_ascii_case("upgrade") {
                keep_upgrade = true;
                continue;
            }
            if t.eq_ignore_ascii_case("connection") {
                continue;
            }
            let lower = t.to_ascii_lowercase();
            if is_protected_from_connection_list(&lower) {
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(lower.as_bytes()) {
                to_remove.push(name);
            }
        }
    }
    for name in to_remove {
        headers.remove(&name);
    }
    headers.remove(header::CONNECTION);
    if keep_upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    }
}

/// Request headers for the upstream: hop-by-hop and spoofable forwarding
/// headers removed, `X-Forwarded-*` set from what the gateway observed.
pub(crate) fn upstream_headers(
    app: &App,
    incoming: &HeaderMap,
    client: IpAddr,
    host: &str,
    keep_upgrade: bool,
) -> HeaderMap {
    upstream_headers_with(
        app.config.tls.is_some(),
        incoming,
        client,
        host,
        keep_upgrade,
    )
}

fn upstream_headers_with(
    tls: bool,
    incoming: &HeaderMap,
    client: IpAddr,
    host: &str,
    keep_upgrade: bool,
) -> HeaderMap {
    let extras = has_connection_extras(incoming);
    let mut out = HeaderMap::with_capacity(incoming.len() + 4);
    for (name, value) in incoming {
        let n = name.as_str();
        let upgrade_header = keep_upgrade && (n == "upgrade" || n == "connection");
        if (!upgrade_header
            && (is_hop_by_hop(n)
                || (extras
                    && !is_protected_from_connection_list(n)
                    && connection_lists(incoming, n))))
            || is_forwarding(n)
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    // HTTP/2 clients send :authority instead of Host; upstreams always receive
    // the canonical validated site hostname without attacker-supplied `:port`
    // suffixes, keeping `Host`, `X-Forwarded-Host`, and response cache keys
    // identical to prevent Host-port cache poisoning.
    let host_value = HeaderValue::from_str(host).ok();
    let host_exact = out
        .get(header::HOST)
        .is_some_and(|v| v.as_bytes() == host.as_bytes());
    if !host_exact && let Some(v) = &host_value {
        out.insert(header::HOST, v.clone());
    }
    // Formatted on the stack; refcounted `Bytes` shared across both headers.
    let mut ip = [0u8; 64];
    let len = {
        use std::io::Write;
        let mut cursor = std::io::Cursor::new(&mut ip[..]);
        let _ = write!(cursor, "{client}");
        cursor.position() as usize
    };
    if let Ok(v) = HeaderValue::from_bytes(&ip[..len]) {
        out.insert(X_FORWARDED_FOR, v.clone());
        out.insert(X_REAL_IP, v);
    }
    let proto = if tls { "https" } else { "http" };
    out.insert(X_FORWARDED_PROTO, HeaderValue::from_static(proto));
    if let Some(v) = host_value {
        out.insert(X_FORWARDED_HOST, v);
    }
    out
}

/// Mutate the client's `HeaderMap` in place for upstream forwarding when the
/// original client headers are no longer needed (the common non-cookie,
/// non-response-inspection proxy path). Produces the exact same headers as
/// [`upstream_headers`] with zero second-`HeaderMap` allocation, zero header
/// cloning, and zero IP/Host formatting on cached values.
#[allow(clippy::too_many_arguments)]
fn prepare_upstream_headers_in_place(
    app: &App,
    site: &Site,
    headers: &mut HeaderMap,
    client: IpAddr,
    peer: SocketAddr,
    peer_ip: Option<&HeaderValue>,
    host: &str,
) {
    prepare_upstream_headers_in_place_with(
        app.config.tls.is_some(),
        site.host_header.as_ref(),
        headers,
        client,
        peer,
        peer_ip,
        host,
    );
}

#[allow(clippy::too_many_arguments)]
fn prepare_upstream_headers_in_place_with(
    tls: bool,
    site_host: Option<&HeaderValue>,
    headers: &mut HeaderMap,
    client: IpAddr,
    peer: SocketAddr,
    peer_ip: Option<&HeaderValue>,
    host: &str,
) {
    if has_connection_extras(headers) {
        *headers = upstream_headers_with(tls, headers, client, host, false);
        return;
    }
    // Collect hop-by-hop and spoofable forwarding keys onto the stack; on an
    // ordinary request this finds 0 or 1 key (`connection`) and never allocates.
    let mut to_remove: [Option<HeaderName>; 16] = [const { None }; 16];
    let mut remove_len = 0usize;
    let mut overflow: Vec<HeaderName> = Vec::new();
    for name in headers.keys() {
        let n = name.as_str();
        if is_hop_by_hop(n) || is_forwarding(n) {
            if remove_len < to_remove.len() {
                to_remove[remove_len] = Some(name.clone());
                remove_len += 1;
            } else {
                overflow.push(name.clone());
            }
        }
    }
    for name in to_remove[..remove_len].iter().flatten() {
        headers.remove(name);
    }
    for name in &overflow {
        headers.remove(name);
    }

    let existing_exact_host = headers
        .get(header::HOST)
        .filter(|v| v.as_bytes() == host.as_bytes())
        .cloned();
    let host_exact = existing_exact_host.is_some();
    let host_value = if let Some(h) = site_host
        && h.as_bytes() == host.as_bytes()
    {
        Some(h.clone())
    } else if let Some(exact) = existing_exact_host {
        Some(exact)
    } else if let Some(pip) = peer_ip
        && pip.as_bytes() == host.as_bytes()
    {
        Some(pip.clone())
    } else {
        HeaderValue::from_str(host).ok()
    };
    if !host_exact && let Some(v) = &host_value {
        headers.insert(header::HOST, v.clone());
    }

    if let Some(pip) = peer_ip
        && client == peer.ip().to_canonical()
    {
        headers.insert(X_FORWARDED_FOR, pip.clone());
        headers.insert(X_REAL_IP, pip.clone());
    } else {
        let mut ip = [0u8; 64];
        let len = {
            use std::io::Write;
            let mut cursor = std::io::Cursor::new(&mut ip[..]);
            let _ = write!(cursor, "{client}");
            cursor.position() as usize
        };
        if let Ok(v) = HeaderValue::from_bytes(&ip[..len]) {
            headers.insert(X_FORWARDED_FOR, v.clone());
            headers.insert(X_REAL_IP, v);
        }
    }
    let proto = if tls { "https" } else { "http" };
    headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static(proto));
    if let Some(v) = host_value {
        headers.insert(X_FORWARDED_HOST, v);
    }
}

/// The upstream's response headers without hop-by-hop ones (including headers
/// nominated by `Connection`), in place.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    crate::upstream_pool::strip_hop_by_hop(headers);
}

fn has_connection_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
}

/// True only when `Upgrade` contains at least one token and *every* token is
/// `websocket` (rejects multi-protocol smuggling like `Upgrade: websocket, h2c`).
fn is_strict_websocket_upgrade(headers: &HeaderMap) -> bool {
    let mut saw_ws = false;
    for val in headers.get_all(header::UPGRADE) {
        let Ok(s) = val.to_str() else {
            return false;
        };
        for token in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if !token.eq_ignore_ascii_case("websocket") {
                return false;
            }
            saw_ws = true;
        }
    }
    saw_ws
}

/// RFC 6455 §4.1: `Sec-WebSocket-Key` must be a single base64-encoded 16-byte
/// nonce (24 ASCII bytes ending in `==`).
fn extract_websocket_key(headers: &HeaderMap) -> Option<&str> {
    let mut iter = headers.get_all(header::SEC_WEBSOCKET_KEY).iter();
    let val = iter.next()?.to_str().ok()?.trim();
    if iter.next().is_some() {
        return None;
    }
    let bytes = val.as_bytes();
    let valid = bytes.len() == 24
        && bytes[22] == b'='
        && bytes[23] == b'='
        && bytes[..22]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    valid.then_some(val)
}

fn is_websocket(req: &Request) -> bool {
    req.method() == wafi_http_types::Method::GET
        && has_connection_upgrade(req.headers())
        && is_strict_websocket_upgrade(req.headers())
        && extract_websocket_key(req.headers()).is_some()
}

/// The route's `upstream_auth` in the headers of a request (`method` to
/// `url`), in place of the client's. False: the credentials could not be
/// had.
async fn add_credentials(
    app: &App,
    site: &Site,
    route: &ProxyRoute,
    (method, url): (&str, &str),
    headers: &mut HeaderMap,
) -> bool {
    let Some(credentials) = &route.auth else {
        return true;
    };
    match credentials.headers(app, method, url).await {
        Ok(credentials) => {
            for (name, value) in credentials {
                headers.insert(name, value);
            }
            true
        }
        Err(e) => {
            tracing::error!(site = %site.name, error = %format!("{e:#}"), "upstream credentials unavailable");
            false
        }
    }
}

/// Compute the canonical headers that the proxy would send upstream for
/// `req` (sanitized hop-by-hop/forwarding headers, authoritative `Host`,
/// `X-Forwarded-*`/`X-Real-IP`/`X-Forwarded-Prefix`, verified `Client-Cert*`,
/// and site/route request header rules) without mutating `req`, so shared
/// cache `Vary` lookups and variant storage key off the exact headers the
/// origin observes.
pub(crate) fn canonical_cache_headers(
    app: &App,
    site: &Site,
    peer: SocketAddr,
    host: &str,
    req: &Request,
) -> HeaderMap {
    let ctx = req
        .extensions()
        .get::<RequestContext>()
        .cloned()
        .unwrap_or_else(|| crate::edge_guard::context(app, peer, req));
    let mut headers = upstream_headers(app, req.headers(), ctx.ip, host, false);
    if site.forward_client_cert
        && let Some(cert) = req
            .extensions()
            .get::<Arc<crate::edge::TlsInfo>>()
            .and_then(|t| t.client_cert.as_ref())
    {
        let (leaf, chain) = cert.rfc9440();
        headers.insert(HeaderName::from_static("client-cert"), leaf);
        if let Some(chain) = chain {
            headers.insert(HeaderName::from_static("client-cert-chain"), chain);
        }
    }
    let trace_id = req
        .extensions()
        .get::<crate::trace::TraceContext>()
        .map(|t| t.trace_id())
        .unwrap_or_default();
    let vars = crate::site_rules::Vars {
        client_ip: ctx.ip.to_string(),
        host,
        method: req.method().as_str(),
        path: req.uri().path(),
        query: req.uri().query().unwrap_or(""),
        scheme: if app.config.tls.is_some() {
            "https"
        } else {
            "http"
        },
        request_id: &ctx.request_id,
        trace_id: &trace_id,
        principal: req
            .extensions()
            .get::<crate::ext::Principal>()
            .map_or("", |p| p.id.as_str()),
    };
    if let Some(route) = site.route_at(crate::sites::route_of(site, req)) {
        let path_and_query = req.uri().path_and_query().map_or("/", |p| p.as_str());
        let (_, stripped) = route.upstream_target(path_and_query);
        forwarded_prefix(&mut headers, stripped);
        if !site.rules.headers.request.is_empty() || !route.headers.request.is_empty() {
            crate::site_rules::apply_request(site, route, &mut headers, &vars);
        }
    } else if !site.rules.headers.request.is_empty() {
        site.rules.headers.request.apply(&mut headers, &vars);
    }
    headers
}

/// The rest of what a request to an upstream carries: the client
/// certificate (RFC 9440, `forward_client_cert`), the trace context, and
/// the site's and route's header rules.
fn prepare(
    app: &App,
    site: &Site,
    route: &ProxyRoute,
    ctx: &RequestContext,
    host: &str,
    parts: &wafi_http_types::request::Parts,
    headers: &mut HeaderMap,
) {
    if site.forward_client_cert
        && let Some(cert) = parts
            .extensions
            .get::<Arc<crate::edge::TlsInfo>>()
            .and_then(|t| t.client_cert.as_ref())
    {
        let (leaf, chain) = cert.rfc9440();
        headers.insert(HeaderName::from_static("client-cert"), leaf);
        if let Some(chain) = chain {
            headers.insert(HeaderName::from_static("client-cert-chain"), chain);
        }
    }
    let trace = parts.extensions.get::<crate::trace::TraceContext>();
    if let Some(trace) = trace {
        trace.propagate(headers, None);
    }
    if site.rules.headers.request.is_empty() && route.headers.request.is_empty() {
        return;
    }
    let trace_id = trace.map(|t| t.trace_id()).unwrap_or_default();
    let vars = crate::site_rules::Vars {
        client_ip: ctx.ip.to_string(),
        host,
        method: parts.method.as_str(),
        path: parts.uri.path(),
        query: parts.uri.query().unwrap_or(""),
        scheme: if app.config.tls.is_some() {
            "https"
        } else {
            "http"
        },
        request_id: &ctx.request_id,
        trace_id: &trace_id,
        principal: parts
            .extensions
            .get::<crate::ext::Principal>()
            .map_or("", |p| p.id.as_str()),
    };
    crate::site_rules::apply_request(site, route, headers, &vars);
}

/// A client span for an upstream attempt (sampled traces), its
/// `traceparent` in `headers`.
fn client_span(
    app: &App,
    trace: Option<&crate::trace::TraceContext>,
    method: &str,
    url: &str,
    headers: &mut HeaderMap,
) -> Option<(Arc<crate::trace::Tracer>, crate::trace::ClientSpan)> {
    let (tracer, trace) = (app.tracer.as_ref()?, trace?);
    if !trace.sampled {
        return None;
    }
    let span = tracer.client_span(trace, method, url);
    trace.propagate(headers, Some(span.span));
    Some((tracer.clone(), span))
}

/// The site's proof of origin (`origin_auth`) for a request as the
/// upstream receives it (`target`: a URL, or a path and query); replaces
/// any value the client sent.
fn sign_origin(site: &Site, headers: &mut HeaderMap, method: &str, target: &str) {
    let Some(origin) = &site.origin_auth else {
        return;
    };
    let path = match target.find("://") {
        Some(i) => target[i + 3..]
            .find('/')
            .map_or("/", |j| &target[i + 3 + j..]),
        None => target,
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let value = origin.value(method, &host, path, crate::security::state::now());
    headers.insert(origin.header.clone(), value);
}

/// The request target for an upstream from its pool: the base URL's path,
/// then the (possibly stripped) path and query. The client's own target is
/// reused when it is all of it.
fn origin_form(
    origin: &crate::upstream_pool::Origin,
    target: &str,
    client: &wafi_http_types::Uri,
) -> Option<wafi_http_types::Uri> {
    if !origin.path.is_empty() {
        return format!("{}{}", origin.path, target).parse().ok();
    }
    match client.path_and_query() {
        Some(own) if own.as_str() == target => Some(own.clone().into()),
        _ => target.parse().ok(),
    }
}

/// A body that holds something (a request in flight) until it ends.
struct Held<B, T> {
    inner: B,
    _held: T,
}

impl<B, T> wafi_http_types::body::Body for Held<B, T>
where
    B: wafi_http_types::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    T: Unpin,
{
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<wafi_http_types::body::Frame<Bytes>, wafi_http::Error>>>
    {
        std::pin::Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map_err(wafi_http::Error::new)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> wafi_http_types::body::SizeHint {
        self.inner.size_hint()
    }
}

struct Logged {
    record: Option<Box<(RequestRecord, Instant)>>,
}

impl Logged {
    #[inline]
    fn disabled() -> Self {
        Self { record: None }
    }

    #[inline]
    fn enabled(record: RequestRecord) -> Self {
        Self {
            record: Some(Box::new((record, Instant::now()))),
        }
    }

    #[inline]
    fn set_waf(&mut self, tag: String) {
        if let Some(inner) = &mut self.record {
            inner.0.waf = Some(tag);
        }
    }

    #[inline]
    fn set_attempts(&mut self, attempts: u32) {
        if let Some(inner) = &mut self.record {
            inner.0.attempts = attempts;
        }
    }

    #[inline]
    fn finish(self, app: &App, site: &Site, status: u16, upstream: Option<&str>, outcome: &str) {
        site.inc_request_status(status, &app.metrics.site_requests);
        if let Some(inner) = self.record {
            let (mut record, started) = *inner;
            record.status = status;
            record.node = upstream.map(str::to_string);
            record.outcome = outcome.to_string();
            record.duration_ms = started.elapsed().as_millis() as u64;
            app.reqlog.record(record);
        }
    }
}

/// A gRPC call: to the route's next upstream over HTTP/2, both ways
/// streamed. A call is not retried elsewhere (its messages may be under
/// way); an upstream that cannot be reached is avoided for a while.
#[allow(clippy::too_many_arguments)]
async fn grpc(
    app: &Arc<App>,
    site: &Arc<Site>,
    api: Option<&Arc<crate::api::SiteApi>>,
    route: &ProxyRoute,
    (ip, peer): (IpAddr, SocketAddr),
    host: &str,
    ctx: &RequestContext,
    req: Request,
    log: Logged,
    waf: Option<(&Arc<crate::waf::Waf>, Mode)>,
) -> Response {
    use crate::grpc::{code, error, forward};
    // Issue #151: gRPC method allow/deny + FileDescriptorSet + Protobuf wire
    // & semantic inspection before forwarding upstream (pre-buffered for the
    // initial frame(s) and streaming frame-by-frame thereafter).
    let mut req = req;
    let streaming_refusal: Arc<std::sync::Mutex<Option<crate::api::GrpcRefusal>>> =
        Arc::new(std::sync::Mutex::new(None));
    // The values of the frames read before forwarding go to the WAF's body
    // phase (`GRPC_FIELDS`) when it is still to run; the guard judges the
    // frames that stream after it, and all of them otherwise.
    let waf_takes_values = waf.is_some()
        && req
            .extensions()
            .get::<crate::edge_guard::WafBodyPending>()
            .is_some();
    // Values are judged semantically only with the WAF's semantic rules on.
    let semantic = waf.is_some_and(|(w, _)| w.semantic);
    let mut waf_values: Vec<(String, String)> = Vec::new();
    if let Some(grpc_guard) = api.and_then(|a| a.grpc.as_ref()) {
        let req_path = req.uri().path().to_string();
        let block = grpc_guard.config.mode == crate::api::Mode::Block;
        let path_or_enc_err: Result<Option<String>, crate::api::GrpcRefusal> =
            match grpc_guard.inspect_path(&req_path) {
                Err(refusal) => Err(refusal),
                Ok(_) => {
                    let mut enc_vals = req.headers().get_all("grpc-encoding").iter();
                    match (enc_vals.next(), enc_vals.next()) {
                        (None, _) => Ok(None),
                        (Some(v), None) => match v.to_str() {
                            Ok(s) => Ok(Some(s.trim().to_string())),
                            Err(_) => Err(crate::api::GrpcRefusal {
                                rule: "grpc.malformed_frame".into(),
                                grpc_status: code::INVALID_ARGUMENT,
                                message: "non-ASCII grpc-encoding header".into(),
                                service: None,
                                method: None,
                            }),
                        },
                        (Some(_), Some(_)) => Err(crate::api::GrpcRefusal {
                            rule: "grpc.malformed_frame".into(),
                            grpc_status: code::INVALID_ARGUMENT,
                            message: "duplicate grpc-encoding headers".into(),
                            service: None,
                            method: None,
                        }),
                    }
                }
            };
        match path_or_enc_err {
            Err(refusal) => {
                let event = SecurityEvent::new(
                    ctx,
                    req.method().as_str(),
                    req.uri(),
                    req.headers(),
                    if block { "block" } else { "detect" },
                    "api_grpc",
                    if block { 403 } else { 0 },
                )
                .rule(&refusal.rule)
                .detail(refusal.message.clone());
                app.security.refused(event, ip, false).await;
                if block {
                    log.finish(app, site, 200, None, "rejected:api_grpc");
                    return error(refusal.grpc_status, &refusal.message);
                }
            }
            Ok(enc) => {
                let limits = &grpc_guard.config.limits;
                let max_frame_wire = limits.max_message_bytes.saturating_add(5);
                let max_buf_bytes = limits
                    .max_inspect_bytes
                    .max(max_frame_wire)
                    .min(site.max_body_bytes.max(1024));
                let read_timeout = app
                    .config
                    .timeouts
                    .idle_opt()
                    .unwrap_or(Duration::from_secs(60));
                let Some(mut mem_permit) = app.body_budget.try_reserve(0) else {
                    app.metrics
                        .bulkhead_rejected
                        .with_label_values(&[site.name.as_str(), "memory"])
                        .inc();
                    log.finish(app, site, 200, None, "rejected:memory_budget");
                    return error(
                        code::RESOURCE_EXHAUSTED,
                        "gateway body buffer capacity reached",
                    );
                };
                let (parts, body) = req.into_parts();
                use wafi_common::future::StreamExt;
                let mut stream = body.into_data_stream();
                let mut buf = bytes::BytesMut::new();
                let mut verified_frames: std::collections::VecDeque<Bytes> =
                    std::collections::VecDeque::new();
                let mut verified_bytes = 0usize;
                let mut frames_inspected = 0usize;
                let mut fields_decoded = 0usize;
                let mut eof = false;
                let mut passthrough = false;

                // Pre-buffer synchronously until EOF or at least one complete
                // gRPC frame is inspected (avoiding bidi-stream deadlocks
                // while rejecting malformed/oversized/malicious unary frames
                // before contacting upstream).
                while frames_inspected == 0 && !eof && !passthrough {
                    match tokio::time::timeout(read_timeout, stream.next()).await {
                        Ok(Some(Ok(chunk))) => {
                            let mut rem: &[u8] = &chunk;
                            while !rem.is_empty() {
                                if passthrough {
                                    verified_frames.push_back(Bytes::copy_from_slice(rem));
                                    break;
                                }
                                if buf.len() < 5 {
                                    let take = (5 - buf.len()).min(rem.len());
                                    let needed = verified_bytes
                                        .saturating_add(buf.len())
                                        .saturating_add(take);
                                    if needed > mem_permit.reserved()
                                        && !mem_permit.try_grow(needed - mem_permit.reserved())
                                    {
                                        app.metrics
                                            .bulkhead_rejected
                                            .with_label_values(&[site.name.as_str(), "memory"])
                                            .inc();
                                        log.finish(app, site, 200, None, "rejected:memory_budget");
                                        return error(
                                            code::RESOURCE_EXHAUSTED,
                                            "gateway body buffer capacity reached",
                                        );
                                    }
                                    buf.extend_from_slice(&rem[..take]);
                                    rem = &rem[take..];
                                    if buf.len() < 5 {
                                        break;
                                    }
                                }
                                let compressed = buf[0];
                                let msg_len =
                                    u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                                let frame_wire = 5usize.saturating_add(msg_len);
                                let hdr_refusal = if compressed > 1 {
                                    Some(crate::api::GrpcRefusal {
                                        rule: "grpc.malformed_frame".into(),
                                        grpc_status: code::INVALID_ARGUMENT,
                                        message: format!(
                                            "invalid gRPC compressed flag {compressed}"
                                        ),
                                        service: None,
                                        method: None,
                                    })
                                } else if msg_len > limits.max_message_bytes
                                    || frame_wire > max_buf_bytes
                                {
                                    Some(crate::api::GrpcRefusal {
                                        rule: "grpc.message_too_large".into(),
                                        grpc_status: code::RESOURCE_EXHAUSTED,
                                        message: format!(
                                            "gRPC frame length {msg_len} exceeds limit {}",
                                            limits.max_message_bytes
                                        ),
                                        service: None,
                                        method: None,
                                    })
                                } else {
                                    None
                                };
                                if let Some(refusal) = hdr_refusal {
                                    let event = SecurityEvent::new(
                                        ctx,
                                        parts.method.as_str(),
                                        &parts.uri,
                                        &parts.headers,
                                        if block { "block" } else { "detect" },
                                        "api_grpc",
                                        if block { 403 } else { 0 },
                                    )
                                    .rule(&refusal.rule)
                                    .detail(refusal.message.clone());
                                    app.security.refused(event, ip, false).await;
                                    if block {
                                        log.finish(app, site, 200, None, "rejected:api_grpc");
                                        return error(refusal.grpc_status, &refusal.message);
                                    }
                                    passthrough = true;
                                    verified_frames.push_back(buf.split().freeze());
                                    verified_frames.push_back(Bytes::copy_from_slice(rem));
                                    break;
                                }
                                let take = (frame_wire - buf.len()).min(rem.len());
                                let needed = verified_bytes
                                    .saturating_add(buf.len())
                                    .saturating_add(take);
                                if needed > mem_permit.reserved()
                                    && !mem_permit.try_grow(needed - mem_permit.reserved())
                                {
                                    app.metrics
                                        .bulkhead_rejected
                                        .with_label_values(&[site.name.as_str(), "memory"])
                                        .inc();
                                    log.finish(app, site, 200, None, "rejected:memory_budget");
                                    return error(
                                        code::RESOURCE_EXHAUSTED,
                                        "gateway body buffer capacity reached",
                                    );
                                }
                                buf.extend_from_slice(&rem[..take]);
                                rem = &rem[take..];
                                if buf.len() == frame_wire {
                                    let frame = buf.split_to(frame_wire).freeze();
                                    let inspected = if waf_takes_values || !semantic {
                                        grpc_guard
                                            .extract_single_frame(
                                                &req_path,
                                                enc.as_deref(),
                                                (compressed, &frame[5..]),
                                                &mut frames_inspected,
                                                &mut fields_decoded,
                                            )
                                            .map(|report| {
                                                waf_values.extend(
                                                    report
                                                        .values
                                                        .into_iter()
                                                        .map(|v| (v.name, v.value)),
                                                );
                                                None
                                            })
                                    } else {
                                        grpc_guard
                                            .inspect_single_frame(
                                                &req_path,
                                                enc.as_deref(),
                                                compressed,
                                                &frame[5..],
                                                &mut frames_inspected,
                                                &mut fields_decoded,
                                            )
                                            .map(|(_, notice)| notice)
                                    };
                                    let (refusal, notice) = match inspected {
                                        Ok(notice) => (notice, true),
                                        Err(refusal) => (Some(refusal), false),
                                    };
                                    if let Some(refusal) = refusal {
                                        // A notice (an incomplete inspection)
                                        // never blocks alone.
                                        let block = block && !notice;
                                        let event = SecurityEvent::new(
                                            ctx,
                                            parts.method.as_str(),
                                            &parts.uri,
                                            &parts.headers,
                                            if block { "block" } else { "detect" },
                                            "api_grpc",
                                            if block { 403 } else { 0 },
                                        )
                                        .rule(&refusal.rule)
                                        .detail(refusal.message.clone());
                                        app.security.refused(event, ip, false).await;
                                        if block {
                                            log.finish(app, site, 200, None, "rejected:api_grpc");
                                            return error(refusal.grpc_status, &refusal.message);
                                        }
                                    }
                                    verified_bytes = verified_bytes.saturating_add(frame.len());
                                    verified_frames.push_back(frame);
                                }
                            }
                        }
                        Ok(None) => {
                            eof = true;
                        }
                        Ok(Some(Err(_))) => {
                            log.finish(app, site, 200, None, "rejected:grpc_body_read_error");
                            return error(
                                code::INVALID_ARGUMENT,
                                "failed to read gRPC request body",
                            );
                        }
                        Err(_) => {
                            log.finish(app, site, 200, None, "rejected:grpc_body_timeout");
                            return error(code::DEADLINE_EXCEEDED, "gRPC request body timed out");
                        }
                    }
                }

                let rebuilt = if eof {
                    if !buf.is_empty() && !passthrough {
                        let refusal = crate::api::GrpcRefusal {
                            rule: "grpc.malformed_frame".into(),
                            grpc_status: code::INVALID_ARGUMENT,
                            message: format!(
                                "truncated gRPC frame on EOF ({} trailing bytes)",
                                buf.len()
                            ),
                            service: None,
                            method: None,
                        };
                        let event = SecurityEvent::new(
                            ctx,
                            parts.method.as_str(),
                            &parts.uri,
                            &parts.headers,
                            if block { "block" } else { "detect" },
                            "api_grpc",
                            if block { 403 } else { 0 },
                        )
                        .rule(&refusal.rule)
                        .detail(refusal.message.clone());
                        app.security.refused(event, ip, false).await;
                        if block {
                            log.finish(app, site, 200, None, "rejected:api_grpc");
                            return error(refusal.grpc_status, &refusal.message);
                        }
                        verified_frames.push_back(buf.split().freeze());
                    }
                    if verified_frames.is_empty() {
                        Body::empty()
                    } else if verified_frames.len() == 1 {
                        Body::from(verified_frames.pop_front().unwrap())
                    } else {
                        let mut combined = bytes::BytesMut::with_capacity(verified_bytes);
                        for f in verified_frames {
                            combined.extend_from_slice(&f);
                        }
                        Body::from(combined.freeze())
                    }
                } else {
                    struct GrpcStreamState<S> {
                        app: Arc<App>,
                        api: Option<Arc<crate::api::SiteApi>>,
                        ctx: RequestContext,
                        method: String,
                        uri: wafi_http_types::Uri,
                        headers: wafi_http_types::HeaderMap,
                        ip: IpAddr,
                        req_path: String,
                        grpc_encoding: Option<String>,
                        block: bool,
                        max_buf_bytes: usize,
                        frames_inspected: usize,
                        fields_decoded: usize,
                        mem_permit: crate::bulkhead::MemoryPermit,
                        pending: std::collections::VecDeque<Bytes>,
                        buf: bytes::BytesMut,
                        stream: S,
                        passthrough: bool,
                        done: bool,
                        streaming_refusal: Arc<std::sync::Mutex<Option<crate::api::GrpcRefusal>>>,
                    }
                    let state = GrpcStreamState {
                        app: Arc::clone(app),
                        api: api.cloned(),
                        ctx: ctx.clone(),
                        method: parts.method.as_str().to_string(),
                        uri: parts.uri.clone(),
                        headers: parts.headers.clone(),
                        ip,
                        req_path,
                        grpc_encoding: enc,
                        block,
                        max_buf_bytes,
                        frames_inspected,
                        fields_decoded,
                        mem_permit,
                        pending: verified_frames,
                        buf,
                        stream,
                        passthrough,
                        done: false,
                        streaming_refusal: Arc::clone(&streaming_refusal),
                    };
                    let checked_stream = wafi_common::future::stream::unfold(
                        state,
                        |mut st| async move {
                            loop {
                                if let Some(chunk) = st.pending.pop_front() {
                                    let queued: usize = st.pending.iter().map(Bytes::len).sum();
                                    st.mem_permit.shrink_to(queued.saturating_add(st.buf.len()));
                                    return Some((Ok::<Bytes, wafi_http::Error>(chunk), st));
                                }
                                if st.done {
                                    return None;
                                }
                                if st.passthrough {
                                    return match st.stream.next().await {
                                        Some(Ok(c)) => Some((Ok(c), st)),
                                        Some(Err(e)) => {
                                            st.done = true;
                                            Some((Err(e), st))
                                        }
                                        None => None,
                                    };
                                }
                                match st.stream.next().await {
                                    Some(Ok(chunk)) => {
                                        let Some(guard) =
                                            st.api.as_ref().and_then(|a| a.grpc.as_ref())
                                        else {
                                            st.passthrough = true;
                                            st.pending.push_back(chunk);
                                            continue;
                                        };
                                        let max_msg = guard.config.limits.max_message_bytes;
                                        let mut rem: &[u8] = &chunk;
                                        while !rem.is_empty() {
                                            if st.passthrough {
                                                st.pending.push_back(Bytes::copy_from_slice(rem));
                                                break;
                                            }
                                            if st.buf.len() < 5 {
                                                let take = (5 - st.buf.len()).min(rem.len());
                                                let queued: usize =
                                                    st.pending.iter().map(Bytes::len).sum();
                                                let needed = queued
                                                    .saturating_add(st.buf.len())
                                                    .saturating_add(take);
                                                if needed > st.mem_permit.reserved()
                                                    && !st
                                                        .mem_permit
                                                        .try_grow(needed - st.mem_permit.reserved())
                                                {
                                                    let refusal = crate::api::GrpcRefusal {
                                                        rule: "grpc.memory_budget".into(),
                                                        grpc_status: code::RESOURCE_EXHAUSTED,
                                                        message:
                                                            "gateway body buffer capacity reached"
                                                                .into(),
                                                        service: None,
                                                        method: None,
                                                    };
                                                    let msg = refusal.message.clone();
                                                    *st.streaming_refusal.lock().unwrap() =
                                                        Some(refusal);
                                                    st.done = true;
                                                    return Some((
                                                        Err(wafi_http::Error::new(
                                                            std::io::Error::other(msg),
                                                        )),
                                                        st,
                                                    ));
                                                }
                                                st.buf.extend_from_slice(&rem[..take]);
                                                rem = &rem[take..];
                                                if st.buf.len() < 5 {
                                                    break;
                                                }
                                            }
                                            let compressed = st.buf[0];
                                            let msg_len = u32::from_be_bytes([
                                                st.buf[1], st.buf[2], st.buf[3], st.buf[4],
                                            ])
                                                as usize;
                                            let frame_wire = 5usize.saturating_add(msg_len);
                                            let hdr_refusal = if compressed > 1 {
                                                Some(crate::api::GrpcRefusal {
                                                    rule: "grpc.malformed_frame".into(),
                                                    grpc_status: code::INVALID_ARGUMENT,
                                                    message: format!(
                                                        "invalid gRPC compressed flag {compressed}"
                                                    ),
                                                    service: None,
                                                    method: None,
                                                })
                                            } else if msg_len > max_msg
                                                || frame_wire > st.max_buf_bytes
                                            {
                                                Some(crate::api::GrpcRefusal {
                                                    rule: "grpc.message_too_large".into(),
                                                    grpc_status: code::RESOURCE_EXHAUSTED,
                                                    message: format!(
                                                        "gRPC frame length {msg_len} exceeds limit {max_msg}"
                                                    ),
                                                    service: None,
                                                    method: None,
                                                })
                                            } else {
                                                None
                                            };
                                            if let Some(refusal) = hdr_refusal {
                                                let event = SecurityEvent::new(
                                                    &st.ctx,
                                                    &st.method,
                                                    &st.uri,
                                                    &st.headers,
                                                    if st.block { "block" } else { "detect" },
                                                    "api_grpc",
                                                    if st.block { 403 } else { 0 },
                                                )
                                                .rule(&refusal.rule)
                                                .detail(refusal.message.clone());
                                                st.app.security.refused(event, st.ip, false).await;
                                                if st.block {
                                                    let msg = refusal.message.clone();
                                                    *st.streaming_refusal.lock().unwrap() =
                                                        Some(refusal);
                                                    st.done = true;
                                                    return Some((
                                                        Err(wafi_http::Error::new(
                                                            std::io::Error::other(msg),
                                                        )),
                                                        st,
                                                    ));
                                                }
                                                st.passthrough = true;
                                                st.pending.push_back(st.buf.split().freeze());
                                                st.pending.push_back(Bytes::copy_from_slice(rem));
                                                break;
                                            }
                                            let take = (frame_wire - st.buf.len()).min(rem.len());
                                            let queued: usize =
                                                st.pending.iter().map(Bytes::len).sum();
                                            let needed = queued
                                                .saturating_add(st.buf.len())
                                                .saturating_add(take);
                                            if needed > st.mem_permit.reserved()
                                                && !st
                                                    .mem_permit
                                                    .try_grow(needed - st.mem_permit.reserved())
                                            {
                                                let refusal = crate::api::GrpcRefusal {
                                                    rule: "grpc.memory_budget".into(),
                                                    grpc_status: code::RESOURCE_EXHAUSTED,
                                                    message: "gateway body buffer capacity reached"
                                                        .into(),
                                                    service: None,
                                                    method: None,
                                                };
                                                let msg = refusal.message.clone();
                                                *st.streaming_refusal.lock().unwrap() =
                                                    Some(refusal);
                                                st.done = true;
                                                return Some((
                                                    Err(wafi_http::Error::new(
                                                        std::io::Error::other(msg),
                                                    )),
                                                    st,
                                                ));
                                            }
                                            st.buf.extend_from_slice(&rem[..take]);
                                            rem = &rem[take..];
                                            if st.buf.len() == frame_wire {
                                                let frame = st.buf.split_to(frame_wire).freeze();
                                                let (refusal, notice) = match guard
                                                    .inspect_single_frame(
                                                        &st.req_path,
                                                        st.grpc_encoding.as_deref(),
                                                        compressed,
                                                        &frame[5..],
                                                        &mut st.frames_inspected,
                                                        &mut st.fields_decoded,
                                                    ) {
                                                    Ok((_, notice)) => (notice, true),
                                                    Err(refusal) => (Some(refusal), false),
                                                };
                                                if let Some(refusal) = refusal {
                                                    // A notice (an incomplete
                                                    // inspection) never blocks alone.
                                                    let block = st.block && !notice;
                                                    let event = SecurityEvent::new(
                                                        &st.ctx,
                                                        &st.method,
                                                        &st.uri,
                                                        &st.headers,
                                                        if block { "block" } else { "detect" },
                                                        "api_grpc",
                                                        if block { 403 } else { 0 },
                                                    )
                                                    .rule(&refusal.rule)
                                                    .detail(refusal.message.clone());
                                                    st.app
                                                        .security
                                                        .refused(event, st.ip, false)
                                                        .await;
                                                    if block {
                                                        let msg = refusal.message.clone();
                                                        *st.streaming_refusal.lock().unwrap() =
                                                            Some(refusal);
                                                        st.done = true;
                                                        return Some((
                                                            Err(wafi_http::Error::new(
                                                                std::io::Error::other(msg),
                                                            )),
                                                            st,
                                                        ));
                                                    }
                                                }
                                                st.pending.push_back(frame);
                                            }
                                        }
                                    }
                                    Some(Err(e)) => {
                                        st.done = true;
                                        return Some((Err(e), st));
                                    }
                                    None => {
                                        st.done = true;
                                        if !st.buf.is_empty() {
                                            let refusal = crate::api::GrpcRefusal {
                                                rule: "grpc.malformed_frame".into(),
                                                grpc_status: code::INVALID_ARGUMENT,
                                                message: format!(
                                                    "truncated gRPC frame on EOF ({} trailing bytes)",
                                                    st.buf.len()
                                                ),
                                                service: None,
                                                method: None,
                                            };
                                            let event = SecurityEvent::new(
                                                &st.ctx,
                                                &st.method,
                                                &st.uri,
                                                &st.headers,
                                                if st.block { "block" } else { "detect" },
                                                "api_grpc",
                                                if st.block { 403 } else { 0 },
                                            )
                                            .rule(&refusal.rule)
                                            .detail(refusal.message.clone());
                                            st.app.security.refused(event, st.ip, false).await;
                                            if st.block {
                                                let msg = refusal.message.clone();
                                                *st.streaming_refusal.lock().unwrap() =
                                                    Some(refusal);
                                                return Some((
                                                    Err(wafi_http::Error::new(
                                                        std::io::Error::other(msg),
                                                    )),
                                                    st,
                                                ));
                                            }
                                            return Some((Ok(st.buf.split().freeze()), st));
                                        }
                                        return None;
                                    }
                                }
                            }
                        },
                    );
                    Body::from_stream(checked_stream)
                };
                req = Request::from_parts(parts, rebuilt);
            }
        }
    }
    // The WAF's body phase the edge guard left pending: the binary
    // Protobuf body is not read; the first frames' text fields are
    // (`GRPC_FIELDS`).
    if let Some((waf, mode)) = waf
        && req
            .extensions_mut()
            .remove::<crate::edge_guard::WafBodyPending>()
            .is_some()
    {
        let values: Option<crate::waf::ProtocolValues> =
            (!waf_values.is_empty()).then(|| waf_values.into());
        let (parts, body) = req.into_parts();
        if let Some((tag, denial)) = Box::pin(body_phase(
            app,
            ctx,
            waf,
            mode,
            &parts,
            peer,
            (b"", values.as_ref()),
        ))
        .await
        {
            let mut log = log;
            log.set_waf(tag);
            log.finish(app, site, denial.status, None, "rejected:waf");
            return error(
                code::PERMISSION_DENIED,
                "request blocked by security policy",
            );
        }
        req = Request::from_parts(parts, body);
    }
    let mut route_permit = match &route.bulkhead {
        Some(bh) => match bh.acquire().await {
            Ok(permit) => Some(permit),
            Err(reason) => {
                let scope = match reason {
                    crate::bulkhead::RejectReason::Saturated => "route",
                    crate::bulkhead::RejectReason::Adaptive => "adaptive",
                };
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), scope])
                    .inc();
                log.finish(app, site, 200, None, "rejected:bulkhead");
                return error(
                    code::RESOURCE_EXHAUSTED,
                    "upstream concurrency limit reached",
                );
            }
        },
        None => None,
    };
    let pick = crate::balance::Pick {
        ip,
        headers: req.headers(),
    };
    let Some(upstream) = route.first_for(&pick) else {
        log.finish(app, site, 200, None, "rejected:no_upstream");
        return error(code::UNAVAILABLE, "no upstream");
    };
    let (observed_gen, _half_open) = match upstream.try_begin_attempt() {
        Some(pair) => pair,
        None => {
            log.finish(app, site, 200, Some(&upstream.base), "rejected:half_open");
            return error(code::UNAVAILABLE, "upstream circuit half-open");
        }
    };
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let (target, stripped) = route.upstream_target(&path_and_query);
    let mut headers = upstream_headers(app, req.headers(), ip, host, false);
    forwarded_prefix(&mut headers, stripped);
    let (parts, body) = req.into_parts();
    prepare(app, site, route, ctx, host, &parts, &mut headers);
    let req = Request::from_parts(parts, body);
    let url = format!("{}{}", upstream.base, target);
    if !add_credentials(app, site, route, ("POST", &url), &mut headers).await {
        log.finish(app, site, 200, None, "upstream_auth_unavailable");
        return error(code::UNAVAILABLE, "upstream credentials unavailable");
    }
    sign_origin(site, &mut headers, "POST", &url);
    let tls = route.tls.as_ref().map(|t| t.current());
    let client = match &tls {
        Some(tls) => &tls.grpc,
        None => match crate::grpc::shared_client() {
            Ok(client) => client,
            Err(e) => {
                log.finish(app, site, 200, None, "upstream_error");
                return error(code::INTERNAL, &format!("{e:#}"));
            }
        },
    };
    let span = client_span(
        app,
        req.extensions().get::<crate::trace::TraceContext>(),
        "POST",
        &url,
        &mut headers,
    );
    let in_flight = crate::balance::InFlight::new(&upstream);
    let sent = forward(
        client,
        &url,
        req,
        headers,
        site.max_body_bytes,
        route.first_byte.unwrap_or(app.config.timeouts.first_byte()),
    )
    .await;
    if let Some((tracer, span)) = span {
        tracer.finish_client(span, sent.as_ref().ok().map(|r| r.status().as_u16()), 0);
    }
    match sent {
        Ok(response) => {
            upstream.record_success(observed_gen, None, app.config.circuit.slow_start_ms);
            if let Some(p) = route_permit.as_mut() {
                p.record_completion();
            }
            if let Some(credentials) = &route.auth {
                // A refusal in gRPC's form counts as a 401. A call cannot
                // be sent again (its messages stream); a nonce asked for
                // is used from the next call on.
                let refused = response
                    .headers()
                    .get("grpc-status")
                    .is_some_and(|s| s.as_bytes() == b"16");
                let status = if refused {
                    StatusCode::UNAUTHORIZED
                } else {
                    response.status()
                };
                credentials.answered(&url, status, response.headers());
            }
            log.finish(
                app,
                site,
                response.status().as_u16(),
                Some(&upstream.base),
                "completed",
            );
            let (parts, body) = response.into_parts();
            Response::from_parts(
                parts,
                Body::new(Held {
                    inner: body,
                    _held: (in_flight, route_permit),
                }),
            )
        }
        Err((status, message)) => {
            if let Some(refusal) = streaming_refusal.lock().unwrap().take() {
                log.finish(app, site, 200, Some(&upstream.base), "rejected:api_grpc");
                return error(refusal.grpc_status, &refusal.message);
            }
            if status == code::UNAVAILABLE {
                upstream.record_failure(&app.config.circuit, &route.upstreams, false);
            }
            tracing::warn!(site = %site.name, upstream = %upstream.base, %message, "gRPC call failed");
            log.finish(app, site, 200, Some(&upstream.base), "upstream_error");
            error(status, &message)
        }
    }
}

/// `forward_auth`: the site's authentication service decides. None lets
/// the request go on (with the identity headers the service returned).
pub async fn forward_auth(
    app: &Arc<App>,
    site: &Arc<Site>,
    peer: SocketAddr,
    host: &str,
    req: &mut Request,
) -> Option<Response> {
    use crate::forward_auth::{Decision, check, excluded, strip_identity};
    let auth = site.forward_auth.as_ref()?;
    // Resolve client IP / context before stripping any client-nominated
    // Connection headers so a custom `edge.client_ip_header` cannot be stripped
    // before `client_ip()` reads it.
    let ctx = crate::edge_guard::context(app, peer, req);
    strip_client_headers_for_dispatch(req, site, |req| {
        req.extensions()
            .get::<crate::edge_guard::WafBodyPending>()
            .is_some()
            || req.extensions().get::<crate::waf::PendingHead>().is_some()
            || app.waf().is_some()
    });
    strip_identity(auth, req.headers_mut());
    let path = req.uri().path().to_string();
    if excluded(auth, &path) {
        return None;
    }
    let log = if app.reqlog.enabled() {
        Logged::enabled(RequestRecord {
            ts: wafi_common::util::unix_now(),
            request_id: ctx.request_id.clone(),
            ja4: ctx.ja4.as_deref().map(str::to_string),
            trace_id: ctx.trace_id.clone(),
            endpoint: format!("{host}{}", crate::edge_guard::truncate_str(&path, 200)),
            client_ip: ctx.ip.to_string(),
            ..Default::default()
        })
    } else {
        Logged::disabled()
    };
    let grpc = crate::grpc::is_grpc(req.headers());
    let request = (req.method(), req.uri(), req.headers());
    match check(app, auth, request, host, ctx.ip).await {
        Ok(Decision::Allow(identity)) => {
            req.headers_mut().extend(identity);
            None
        }
        Ok(Decision::Deny(response)) => {
            log.finish(
                app,
                site,
                response.status().as_u16(),
                None,
                "forward_auth_denied",
            );
            if grpc {
                // A login redirect means the same to a gRPC client as a 401.
                let code = match response.status() {
                    s if s.is_redirection() => crate::grpc::code::UNAUTHENTICATED,
                    s => crate::grpc::status_for(s),
                };
                return Some(crate::grpc::error(
                    code,
                    "denied by the authentication service",
                ));
            }
            Some(response)
        }
        Err(e) => {
            tracing::warn!(site = %site.name, error = %format!("{e:#}"), "forward_auth failed");
            log.finish(app, site, 503, None, "forward_auth_unavailable");
            if grpc {
                return Some(crate::grpc::error(
                    crate::grpc::code::UNAVAILABLE,
                    "authentication unavailable",
                ));
            }
            Some(status(
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication unavailable",
            ))
        }
    }
}

/// Proxy (or serve the files of) a request's route, as the edge guard
/// resolved it.
pub async fn handle(
    app: Arc<App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: SocketAddr,
    host: String,
    mut req: Request,
) -> Response {
    let mut ctx = crate::edge_guard::take_context(&app, peer, &mut req);
    ctx.host = host;
    handle_inner(app, site, route, peer, None, ctx, None, req).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_direct(
    app: Arc<App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    ctx: RequestContext,
    policy: Arc<crate::security::policy::Policy>,
    req: Request,
) -> Response {
    handle_inner(app, site, route, peer, peer_ip, ctx, Some(policy), req).await
}

/// Lean reverse-proxy fast path for the common bodyless, single-attempt,
/// non-WAF HTTP forward case. Keeps the async future and stack frame tiny by
/// boxing `handle_inner` for cold features (bodies, retries, files, gRPC,
/// WebSockets, origin auth, custom request header rules, upstream TLS/auth,
/// tracing, cookie LB).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_fast(
    app: Arc<App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    ip: IpAddr,
    policy: Arc<crate::security::policy::Policy>,
    req: Request,
) -> Response {
    enum Prepared {
        Ready {
            upstream: Arc<crate::sites::Upstream>,
            in_flight: crate::balance::InFlight,
            first_byte: Duration,
            idle_timeout: Option<Duration>,
            total_timeout: Option<Duration>,
            request: wafi_http_types::Request<Body>,
        },
        Immediate(Response),
        Slow(Request),
    }

    let prepared = {
        let path = req.uri().path();
        if app.rss_guard.is_overloaded() && !is_rss_shed_exempt(req.method(), &site, path) {
            app.rss_guard.record_shed();
            app.metrics
                .bulkhead_rejected
                .with_label_values(&[site.name.as_str(), "rss_hard"])
                .inc();
            return shed_503(5, "gateway under memory pressure");
        }
        let can_fast = !policy.inspects_any()
            && app.config.circuit.is_simple()
            && !site.forward_client_cert
            && site.origin_auth.is_none()
            && site.rules.headers.request.is_empty()
            && app.tracer.is_none()
            && req
                .extensions()
                .get::<crate::trace::TraceContext>()
                .is_none()
            && !is_websocket(&req)
            && !crate::edge_guard::declares_body(req.headers(), req.body());
        if !can_fast {
            Prepared::Slow(req)
        } else {
            let Some(route) = site.route_at(route) else {
                site.inc_request_status(404, &app.metrics.site_requests);
                return status(StatusCode::NOT_FOUND, "not found");
            };
            let single_attempt = route.retries.on.is_empty()
                || route.retries.tries.unwrap_or(route.upstreams.len()).max(1) <= 1;
            if route.files.is_some()
                || route.auth.is_some()
                || route.tls.is_some()
                || route.bulkhead.is_some()
                || route.has_upstream_bulkhead
                || !route.headers.request.is_empty()
                || route.balancer.is_cookie()
                || !single_attempt
            {
                Prepared::Slow(req)
            } else {
                let pick = crate::balance::Pick {
                    ip,
                    headers: req.headers(),
                };
                match route.first_for(&pick) {
                    None => {
                        site.inc_request_status(502, &app.metrics.site_requests);
                        Prepared::Immediate(status(StatusCode::BAD_GATEWAY, "upstream unavailable"))
                    }
                    Some(upstream) => match upstream.origin.as_ref() {
                        None => {
                            site.inc_request_status(502, &app.metrics.site_requests);
                            Prepared::Immediate(status(StatusCode::BAD_GATEWAY, "bad upstream URL"))
                        }
                        Some(origin) => {
                            // Copy host onto a small stack buffer (DNS names <= 253 B)
                            // so `req.into_parts()` can mutate `parts.headers` in place
                            // without heap-allocating `ctx.host`.
                            let mut host_buf = [0u8; 256];
                            let mut host_owned: Option<String> = None;
                            let host_len = match crate::sites::request_host_cow(&req) {
                                Some(cow) if cow.len() <= host_buf.len() => {
                                    let len = cow.len();
                                    host_buf[..len].copy_from_slice(cow.as_bytes());
                                    len
                                }
                                Some(cow) => {
                                    host_owned = Some(cow.into_owned());
                                    0
                                }
                                None => 0,
                            };
                            let host = match host_owned.as_deref() {
                                Some(s) => s,
                                None => std::str::from_utf8(&host_buf[..host_len]).unwrap_or(""),
                            };
                            let (mut parts, _body) = req.into_parts();
                            prepare_upstream_headers_in_place(
                                &app,
                                &site,
                                &mut parts.headers,
                                ip,
                                peer,
                                peer_ip.as_ref(),
                                host,
                            );
                            let path_and_query =
                                parts.uri.path_and_query().map_or("/", |p| p.as_str());
                            let (target, stripped) = route.upstream_target(path_and_query);
                            forwarded_prefix(&mut parts.headers, stripped);
                            match origin_form(origin, &target, &parts.uri) {
                                None => {
                                    site.inc_request_status(502, &app.metrics.site_requests);
                                    Prepared::Immediate(status(
                                        StatusCode::BAD_GATEWAY,
                                        "bad upstream URL",
                                    ))
                                }
                                Some(uri) => {
                                    let mut request = wafi_http_types::Request::new(Body::empty());
                                    *request.method_mut() = parts.method;
                                    *request.uri_mut() = uri;
                                    *request.headers_mut() = parts.headers;
                                    let track_in_flight =
                                        route.balancer.tracks_in_flight(route.upstreams.len());
                                    let in_flight =
                                        crate::balance::InFlight::maybe(&upstream, track_in_flight);
                                    let first_byte = route
                                        .first_byte
                                        .unwrap_or(app.config.timeouts.first_byte());
                                    let first_byte = match route.total_timeout {
                                        Some(tot) => first_byte.min(tot),
                                        None => first_byte,
                                    };
                                    Prepared::Ready {
                                        upstream,
                                        in_flight,
                                        first_byte,
                                        idle_timeout: route.idle_timeout,
                                        total_timeout: route.total_timeout,
                                        request,
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    };

    let (upstream, in_flight, first_byte, idle_timeout, total_timeout, request) = match prepared {
        Prepared::Ready {
            upstream,
            in_flight,
            first_byte,
            idle_timeout,
            total_timeout,
            request,
        } => (
            upstream,
            in_flight,
            first_byte,
            idle_timeout,
            total_timeout,
            request,
        ),
        Prepared::Immediate(response) => return response,
        Prepared::Slow(req) => {
            return Box::pin(handle_slow_from_fast(
                app, site, route, peer, peer_ip, ip, policy, req,
            ))
            .await;
        }
    };

    let Some(origin) = upstream.origin.as_ref() else {
        site.inc_request_status(502, &app.metrics.site_requests);
        return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
    };
    // As the other paths: once an upstream's open period has passed, one
    // request at a time probes it.
    let Some((observed_gen, _half_open)) = upstream.try_begin_attempt() else {
        site.inc_request_status(503, &app.metrics.site_requests);
        return shed_503(1, "upstream circuit recovering");
    };
    let req_start = total_timeout.map(|_| tokio::time::Instant::now());
    match timeout(
        first_byte,
        crate::upstream_pool::send_raw_proxied(&app.upstream, origin, request),
    )
    .await
    {
        Ok(Ok(resp)) => {
            let code = resp.status();
            if matches!(code.as_u16(), 502..=504) && app.config.circuit.consecutive_5xx > 0 {
                record_fast_failure(&app, &site, route, &upstream, "5xx");
            } else {
                upstream.record_success(observed_gen, None, app.config.circuit.slow_start_ms);
            }
            let (response_parts, response_body) = resp.into_parts();
            let out_body = match response_body {
                crate::upstream_pool::ResponseBody::Complete(Some(bytes)) if !bytes.is_empty() => {
                    drop(in_flight);
                    Body::from(bytes)
                }
                crate::upstream_pool::ResponseBody::Complete(_) => {
                    drop(in_flight);
                    Body::empty()
                }
                crate::upstream_pool::ResponseBody::Streaming(mut stream) => {
                    let deadline = match (req_start, total_timeout) {
                        (Some(start), Some(tot)) => Some(start + tot),
                        _ => None,
                    };
                    stream.set_timeouts(idle_timeout, deadline);
                    Body::new(Held {
                        inner: *stream,
                        _held: in_flight,
                    })
                }
            };
            site.inc_request_status(code.as_u16(), &app.metrics.site_requests);
            let mut out = Response::new(out_body);
            *out.status_mut() = code;
            *out.headers_mut() = response_parts.headers;
            out
        }
        Ok(Err(e)) => {
            let reason = if e.is_connect() { "connect" } else { "error" };
            record_fast_failure(&app, &site, route, &upstream, reason);
            tracing::warn!(site = %site.name, upstream = %upstream.base, error = %e, "upstream request failed");
            site.inc_request_status(502, &app.metrics.site_requests);
            status(StatusCode::BAD_GATEWAY, "upstream unavailable")
        }
        Err(_) => {
            record_fast_failure(&app, &site, route, &upstream, "timeout");
            site.inc_request_status(504, &app.metrics.site_requests);
            status(StatusCode::GATEWAY_TIMEOUT, "upstream timed out")
        }
    }
}

/// A failure on the fast path, counted against the circuit's thresholds and
/// ejection cap; `reason` labels the trip it causes.
#[cold]
#[inline(never)]
fn record_fast_failure(
    app: &App,
    site: &Site,
    route: RouteMatch,
    upstream: &crate::sites::Upstream,
    reason: &str,
) {
    let siblings = site.route_at(route).map_or(&[][..], |r| &r.upstreams[..]);
    if upstream.record_failure(&app.config.circuit, siblings, reason == "5xx") {
        app.metrics
            .upstream_circuit_trips
            .with_label_values(&[site.name.as_str(), upstream.base.as_str(), reason])
            .inc();
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn handle_slow_from_fast(
    app: Arc<App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    ip: IpAddr,
    policy: Arc<crate::security::policy::Policy>,
    req: Request,
) -> Response {
    let ctx = crate::edge_guard::context_for_fast(&app, peer, ip, &site, &req);
    handle_inner(app, site, route, peer, peer_ip, ctx, Some(policy), req).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_inner(
    app: Arc<App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    mut ctx: RequestContext,
    policy: Option<Arc<crate::security::policy::Policy>>,
    mut req: Request,
) -> Response {
    let ip = ctx.ip;
    // The path and query borrowed, not copied (a `Uri` clone shares its
    // bytes).
    let uri = req.uri().clone();
    let path = uri.path();
    // The record is built only when a request log is kept.
    let mut log = if app.reqlog.enabled() {
        crate::edge_guard::ensure_request_id(&mut ctx);
        Logged::enabled(RequestRecord {
            ts: wafi_common::util::unix_now(),
            request_id: ctx.request_id.clone(),
            ja4: ctx.ja4.as_deref().map(str::to_string),
            trace_id: ctx.trace_id.clone(),
            endpoint: format!("{}{}", ctx.host, crate::edge_guard::truncate_str(path, 200)),
            client_ip: ip.to_string(),
            key_id: req
                .extensions()
                .get::<crate::ext::Principal>()
                .map(|p| p.id.clone()),
            user_agent: req
                .headers()
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(|s| crate::edge_guard::truncate(s, 200)),
            ..Default::default()
        })
    } else {
        Logged::disabled()
    };
    // The WAF's later phases (bodies, responses, messages) name the scope
    // too; a request from the fast path does not carry it yet.
    if app.waf().is_some() && req.extensions().get::<ScopeKey>().is_none() {
        req.extensions_mut().insert(site.scope_of(route).clone());
    }
    let Some(route) = site.route_at(route) else {
        log.finish(&app, &site, 404, None, "no_route");
        return status(StatusCode::NOT_FOUND, "not found");
    };
    if app.rss_guard.is_overloaded() && !is_rss_shed_exempt(req.method(), &site, path) {
        app.rss_guard.record_shed();
        app.metrics
            .bulkhead_rejected
            .with_label_values(&[site.name.as_str(), "rss_hard"])
            .inc();
        log.finish(&app, &site, 503, None, "rss_shed");
        return shed_503(5, "gateway under memory pressure");
    }
    let waf = app.waf();
    let policy = policy.unwrap_or_else(|| app.security.policy.load_full());
    // The scope the router resolved: its profile's WAF mode, inspection.
    let scope = req.extensions().get::<ScopeKey>().cloned();
    let mode = if ctx.skip_waf {
        Mode::Off
    } else {
        policy.waf_mode(scope.as_ref())
    };
    if let Some(files) = &route.files {
        if req
            .extensions_mut()
            .remove::<crate::edge_guard::WafBodyPending>()
            .is_some()
            && let (Some(waf), true) = (&waf, mode != Mode::Off)
        {
            crate::edge_guard::ensure_request_id(&mut ctx);
            let (parts, body) = req.into_parts();
            if let Some((tag, denial)) =
                Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, (b"", None))).await
            {
                log.set_waf(tag);
                log.finish(&app, &site, denial.status, None, "rejected:waf");
                return crate::edge_guard::denial_response(&denial, None);
            }
            req = Request::from_parts(parts, body);
        }
        return Box::pin(serve_files(&app, &site, files, &route.prefix, req, log)).await;
    }
    let api = policy.api(&site.name).cloned();
    if crate::grpc::is_grpc(req.headers()) {
        if !site.grpc {
            log.finish(&app, &site, 200, None, "rejected:grpc_not_enabled");
            return crate::grpc::error(
                crate::grpc::code::UNIMPLEMENTED,
                "gRPC is not enabled for this site",
            );
        }
        if req.method() != wafi_http_types::Method::POST
            || req.version() != wafi_http_types::Version::HTTP_2
        {
            log.finish(&app, &site, 200, None, "rejected:grpc_protocol");
            return crate::grpc::error(
                crate::grpc::code::INVALID_ARGUMENT,
                "gRPC requires HTTP/2 POST",
            );
        }
        crate::edge_guard::ensure_request_id(&mut ctx);
        let host = ctx.host.clone();
        // The WAF's body phase the edge guard left pending runs in `grpc`,
        // after the gRPC guard has read the first frames (`GRPC_FIELDS`).
        let waf = waf.as_ref().filter(|_| mode != Mode::Off);
        return Box::pin(grpc(
            &app,
            &site,
            api.as_ref(),
            route,
            (ip, peer),
            &host,
            &ctx,
            req,
            log,
            waf.map(|w| (w, mode)),
        ))
        .await;
    }
    let inspection = if policy.inspects_any() {
        scope.as_ref().and_then(|s| policy.inspection(s)).cloned()
    } else {
        None
    };
    if is_websocket(&req) {
        crate::edge_guard::ensure_request_id(&mut ctx);
        // RFC 6455 / RFC 9110 §7.8: WebSocket GET upgrades must not carry a
        // request body. Rejecting non-empty bodies prevents smuggling and
        // closes the deferred WAF Phase 2 (`WafBodyPending`) bypass.
        if crate::edge_guard::declares_body(req.headers(), req.body())
            || req.headers().contains_key(header::TRANSFER_ENCODING)
        {
            log.finish(&app, &site, 400, None, "rejected:upgrade_with_body");
            return status(
                StatusCode::BAD_REQUEST,
                "websocket upgrade request must not carry a body",
            );
        }
        if req
            .extensions_mut()
            .remove::<crate::edge_guard::WafBodyPending>()
            .is_some()
            && let (Some(waf), true) = (&waf, mode != Mode::Off)
        {
            let (parts, body) = req.into_parts();
            if let Some((tag, denial)) =
                Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, (b"", None))).await
            {
                log.set_waf(tag);
                log.finish(&app, &site, denial.status, None, "rejected:waf");
                return crate::edge_guard::denial_response(&denial, None);
            }
            req = Request::from_parts(parts, body);
        }
        let inspect = inspection.as_ref().and_then(|i| i.websocket).map(|rules| {
            let mode = policy.waf_mode(scope.as_ref());
            let waf = app
                .waf()
                .filter(|_| rules.waf && !ctx.skip_waf && mode != Mode::Off);
            MessageInspection { rules, waf, mode }
        });
        let host = ctx.host.clone();
        return Box::pin(websocket(
            app,
            site.clone(),
            route,
            &mut ctx,
            peer,
            inspect,
            inspection,
            waf,
            mode,
            host,
            req,
            log,
        ))
        .await;
    }

    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|len| len > site.max_body_bytes) {
        log.finish(&app, &site, 413, None, "rejected:body_too_large");
        return status(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    }

    // Start the total request deadline before route bulkhead queuing so queue
    // wait time counts against `total_ms` too.
    let req_start = tokio::time::Instant::now();
    // Acquire route/site concurrency bulkhead BEFORE buffering bodies so floods
    // against a slow site never consume memory or upstream connections.
    let mut route_permit = match &route.bulkhead {
        Some(bh) => match bh.acquire().await {
            Ok(permit) => Some(permit),
            Err(reason) => {
                let scope = match reason {
                    crate::bulkhead::RejectReason::Saturated => "route",
                    crate::bulkhead::RejectReason::Adaptive => "adaptive",
                };
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), scope])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:bulkhead");
                return shed_503(bh.retry_after_secs(), "upstream concurrency limit reached");
            }
        },
        None => None,
    };
    // HTTP/2 bodies need neither Content-Length nor Transfer-Encoding; the
    // body stream itself knows whether anything follows the headers.
    let has_body = crate::edge_guard::declares_body(req.headers(), req.body());
    // Resolve the API operation and Content-Type even when `!has_body` so
    // required request bodies (`requestBody.required = true`) cannot be
    // bypassed by omitting Content-Length or sending Content-Length: 0.
    let api_matched = req.extensions().get::<crate::api::ApiOperation>().cloned();
    let api_operation = api_matched
        .as_ref()
        .filter(|o| o.operation.body.is_some() || !o.operation.body_content_types.is_empty())
        .cloned();
    let graphql_guard = api
        .as_ref()
        .and_then(|a| a.graphql.as_ref())
        .filter(|g| g.matches_path(path));
    // The API protection's contract-free body check (`api::generic`):
    // writes by a caller without credentials.
    let api_generic_body = api.is_some()
        && matches!(
            *req.method(),
            wafi_http_types::Method::POST
                | wafi_http_types::Method::PUT
                | wafi_http_types::Method::PATCH
        )
        && !crate::api::generic::carries_credentials(
            req.headers().keys().map(|k| k.as_str()),
            req.uri().query().unwrap_or(""),
        );
    let content_type = if inspection.is_some()
        || api_operation.is_some()
        || graphql_guard.is_some()
        || api_generic_body
    {
        req.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    } else {
        None
    };
    let multiple_content_types = req.headers().get_all(header::CONTENT_TYPE).iter().count() > 1;
    let invalid_content_type = req
        .headers()
        .get_all(header::CONTENT_TYPE)
        .iter()
        .any(|v| v.to_str().is_err());
    let antivirus = if has_body {
        inspection
            .as_ref()
            .filter(|i| {
                i.scan_uploads && crate::security::antivirus::scannable_headers(req.headers())
            })
            .and(policy.antivirus.as_ref())
    } else {
        None
    };
    let (mut parts, body) = req.into_parts();
    let mut body = Some(body);

    // Bodies are buffered when something must inspect them (and so can be
    // retried); otherwise they stream straight through, size-limited.
    let mut buffered: Option<Bytes> = (!has_body).then(Bytes::new);
    let mut waf_request_body: Option<Bytes> = None;
    let mut _mem_permit: Option<crate::bulkhead::MemoryPermit> = None;
    let mut _waf_decoded_permit: Option<crate::bulkhead::MemoryPermit> = None;
    let keep_waf_decoded = waf.is_some()
        && mode != Mode::Off
        && inspection.as_ref().is_some_and(|i| i.inspect_responses);
    let api_violations: Vec<crate::api::ContractDeviation>;
    let mut graphql_refusal: Option<crate::api::GraphQlRefusal> = None;
    if has_body
        && (mode != Mode::Off
            || antivirus.is_some()
            || api_operation.is_some()
            || api_generic_body
            || graphql_guard.is_some())
    {
        use wafi_common::future::StreamExt;
        crate::edge_guard::ensure_request_id(&mut ctx);
        let initial_reserve = declared.unwrap_or(0);
        let Some(mut mem_permit) = app.body_budget.try_reserve(initial_reserve) else {
            app.metrics
                .bulkhead_rejected
                .with_label_values(&[site.name.as_str(), "memory"])
                .inc();
            log.finish(&app, &site, 503, None, "rejected:memory_budget");
            return shed_503(1, "gateway body buffer capacity reached");
        };
        let body_timeout = {
            let base = Duration::from_millis(app.config.edge.body_read_timeout_ms);
            match route.total_timeout {
                Some(tot) => {
                    let rem = tot.saturating_sub(req_start.elapsed());
                    if rem.is_zero() {
                        log.finish(&app, &site, 504, None, "upstream_timeout");
                        return status(StatusCode::GATEWAY_TIMEOUT, "request timed out");
                    }
                    base.min(rem)
                }
                None => base,
            }
        };
        let mut data_stream = body.take().expect("unread").into_data_stream();
        let mut buf = bytes::BytesMut::with_capacity(declared.unwrap_or(0).min(64 * 1024));
        enum ReadErr {
            TooLarge,
            MemoryBudget,
            Io,
        }
        let read_res = timeout(body_timeout, async {
            while let Some(item) = data_stream.next().await {
                let chunk = item.map_err(|_| ReadErr::Io)?;
                let next_len = buf.len().saturating_add(chunk.len());
                if next_len > site.max_body_bytes {
                    return Err(ReadErr::TooLarge);
                }
                if next_len > mem_permit.reserved()
                    && !mem_permit.try_grow(next_len - mem_permit.reserved())
                {
                    return Err(ReadErr::MemoryBudget);
                }
                buf.extend_from_slice(&chunk);
            }
            Ok::<_, ReadErr>(())
        })
        .await;
        match read_res {
            Ok(Ok(())) => {}
            Ok(Err(ReadErr::TooLarge)) => {
                log.finish(&app, &site, 413, None, "rejected:body_too_large");
                return status(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            }
            Ok(Err(ReadErr::MemoryBudget)) => {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "memory"])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:memory_budget");
                return shed_503(1, "gateway body buffer capacity reached");
            }
            Ok(Err(ReadErr::Io)) => {
                log.finish(&app, &site, 400, None, "rejected:body_read_error");
                return status(StatusCode::BAD_REQUEST, "failed to read request body");
            }
            Err(_) => {
                log.finish(&app, &site, 408, None, "rejected:body_timeout");
                return status(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body was not received in time",
                );
            }
        }
        let bytes = buf.freeze();
        mem_permit.shrink_to(bytes.len());
        _mem_permit = Some(mem_permit);
        // Everything below inspects the body as the upstream will read it.
        // Decoded bytes are reserved incrementally from `app.body_budget`
        // during decompression so compressed bodies cannot burst past the
        // gateway memory cap before the permit check runs.
        let mut _decoded_permit: Option<crate::bulkhead::MemoryPermit> = None;
        // A body with a Content-Encoding is decoded on the compute pool when
        // it takes large inspections (`edge.waf_offload_bytes`): its size
        // once decoded is unknown until then, and inflating a decompression
        // bomb up to the limit on a core's event loop stalled every
        // connection of that core. A full queue sheds the request: the body
        // could not be inspected.
        let codings = crate::coding::codings(&parts.headers);
        let decoding = if app.config.edge.waf_offload_bytes > 0 && !codings.is_empty() {
            let (headers, body) = (parts.headers.clone(), bytes.clone());
            let (limit, budget) = (site.max_body_bytes, app.body_budget.clone());
            let ratio = app.config.edge.max_decompression_ratio;
            let cost = decode_offload_cost(bytes.len(), limit, ratio, codings.len());
            let decode =
                crate::compute::Offload::new(&app.compute.decode, 1, app.compute.client_key(ip));
            match decode
                .run(cost, move || {
                    decode_body(&headers, &body, limit, ratio, &budget)
                })
                .await
            {
                Ok(decoding) => decoding,
                Err(crate::compute::Busy(_)) => {
                    app.metrics
                        .bulkhead_rejected
                        .with_label_values(&[site.name.as_str(), "decode_pool"])
                        .inc();
                    log.finish(&app, &site, 503, None, "rejected:decode_busy");
                    return shed_503(1, "gateway busy");
                }
            }
        } else {
            decode_body(
                &parts.headers,
                &bytes,
                site.max_body_bytes,
                app.config.edge.max_decompression_ratio,
                &app.body_budget,
            )
        };
        let inspected = match decoding {
            Ok((None, _)) => bytes.clone(),
            Ok((Some(decoded), dp)) => {
                _decoded_permit = dp;
                Bytes::from(decoded)
            }
            Err(crate::coding::CodingError::BudgetExceeded) => {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "memory"])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:memory_budget");
                return shed_503(1, "gateway body buffer capacity reached");
            }
            Err(e) => {
                let event = SecurityEvent::new(
                    &ctx,
                    parts.method.as_str(),
                    &parts.uri,
                    &parts.headers,
                    "block",
                    "content_coding",
                    e.status().as_u16(),
                );
                app.security
                    .refused(event.detail(e.message()), ip, false)
                    .await;
                log.finish(
                    &app,
                    &site,
                    e.status().as_u16(),
                    None,
                    "rejected:content_coding",
                );
                return (
                    e.status(),
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    e.message(),
                )
                    .into_response();
            }
        };
        // The GraphQL guard reads the request first, so that the WAF's rules
        // see its values (`GQL_ARGS`, `GQL_VARS`); its refusal is acted on
        // after the body checks, as before.
        let mut protocol_values = None;
        if let Some(gql) = graphql_guard {
            if multiple_content_types || invalid_content_type {
                graphql_refusal = Some(crate::api::GraphQlRefusal {
                    rule: "graphql.malformed_payload".into(),
                    status: 400,
                    message: "ambiguous or non-ASCII Content-Type header on GraphQL request".into(),
                    operation: None,
                });
            } else {
                match gql.inspect(
                    parts.method.as_str(),
                    parts.uri.query().unwrap_or(""),
                    content_type.as_deref(),
                    &inspected,
                ) {
                    Ok(report) => protocol_values = gql.protocol_values(report),
                    Err(refusal) => graphql_refusal = Some(refusal),
                }
            }
        }
        let checks = BodyChecks {
            app: &app,
            site: &site,
            parts: &parts,
            peer,
            ip,
            waf: waf.as_ref(),
            mode,
            content_type: content_type.as_deref(),
            multiple_content_types,
            antivirus,
            api_operation: api_operation.as_ref(),
            api_generic_body,
            body_read: true,
            protocol_values: protocol_values.as_ref(),
            graphql: graphql_guard.is_some(),
        };
        match Box::pin(checks.run(&mut ctx, log, &inspected)).await {
            Ok((kept, violations)) => {
                log = kept;
                api_violations = violations;
            }
            Err(refused) => return refused,
        }
        if keep_waf_decoded {
            waf_request_body = Some(inspected);
            _waf_decoded_permit = _decoded_permit;
        } else {
            drop(inspected);
            drop(_decoded_permit);
        }
        buffered = Some(bytes);
    } else {
        // No body was read: the same checks on an empty body (the WAF's
        // body phase only if the edge guard left it pending).
        // The GraphQL guard reads the request first, so that the WAF's rules
        // see its values (`GQL_ARGS`, `GQL_VARS`); its refusal is acted on
        // after the body checks, as before.
        let mut protocol_values = None;
        if let Some(gql) = graphql_guard {
            if multiple_content_types || invalid_content_type {
                graphql_refusal = Some(crate::api::GraphQlRefusal {
                    rule: "graphql.malformed_payload".into(),
                    status: 400,
                    message: "ambiguous or non-ASCII Content-Type header on GraphQL request".into(),
                    operation: None,
                });
            } else {
                match gql.inspect(
                    parts.method.as_str(),
                    parts.uri.query().unwrap_or(""),
                    content_type.as_deref(),
                    b"",
                ) {
                    Ok(report) => protocol_values = gql.protocol_values(report),
                    Err(refusal) => graphql_refusal = Some(refusal),
                }
            }
        }
        let checks = BodyChecks {
            app: &app,
            site: &site,
            parts: &parts,
            peer,
            ip,
            waf: waf.as_ref(),
            mode,
            content_type: content_type.as_deref(),
            multiple_content_types,
            antivirus: None,
            api_operation: api_operation.as_ref(),
            api_generic_body: false,
            body_read: false,
            protocol_values: protocol_values.as_ref(),
            graphql: graphql_guard.is_some(),
        };
        match Box::pin(checks.run(&mut ctx, log, &Bytes::new())).await {
            Ok((kept, violations)) => {
                log = kept;
                api_violations = violations;
            }
            Err(refused) => return refused,
        }
    }
    if let (Some(gql), Some(refusal)) = (graphql_guard, graphql_refusal) {
        crate::edge_guard::ensure_request_id(&mut ctx);
        let block = gql.config.mode == crate::api::Mode::Block;
        let detail = match &refusal.operation {
            Some(op) => format!("op={op} {}", refusal.message),
            None => refusal.message.clone(),
        };
        let event = SecurityEvent::new(
            &ctx,
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            if block { "block" } else { "detect" },
            "api_graphql",
            if block { refusal.status } else { 0 },
        )
        .rule(&refusal.rule)
        .detail(detail);
        app.security.refused(event, ip, false).await;
        if block {
            log.finish(&app, &site, refusal.status, None, "rejected:api_graphql");
            return refusal.into_response();
        }
    }
    let mut first_blocking_api_violation: Option<crate::api::ContractDeviation> = None;
    for violation in api_violations {
        let action = api.as_ref().map_or(crate::api::Mode::Detect, |a| {
            a.config.action_for(violation.kind)
        });
        if action == crate::api::Mode::Off {
            continue;
        }
        crate::edge_guard::ensure_request_id(&mut ctx);
        let block = action == crate::api::Mode::Block;
        let source = if violation.signal == "bola_suspect" {
            "api_bola"
        } else {
            "api"
        };
        let event = SecurityEvent::new(
            &ctx,
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            if block { "block" } else { "detect" },
            source,
            if block { violation.status } else { 0 },
        )
        .rule(violation.kind.as_str())
        .detail(violation.audit_reason());
        app.security.refused(event, ip, false).await;
        if block && first_blocking_api_violation.is_none() {
            first_blocking_api_violation = Some(violation);
        }
    }
    if let Some(violation) = first_blocking_api_violation {
        log.finish(&app, &site, violation.status, None, "rejected:api");
        return (
            StatusCode::from_u16(violation.status).unwrap_or(StatusCode::BAD_REQUEST),
            wafi_http::router::Json(wafi_common::json!({
                "error": if violation.kind.is_contract_free() {
                    violation.kind.refusal_text()
                } else {
                    "request body not in the API description"
                },
                "kind": violation.kind.as_str(),
                "detail": violation.reason,
            })),
        )
            .into_response();
    }
    let mut streaming = match (&buffered, body.take()) {
        (None, Some(body)) => Some(Body::new(
            wafi_http_types::body::util::Limited::new(body, site.max_body_bytes)
                .map_err(wafi_http::Error::new),
        )),
        _ => None,
    };

    // Pick upstream(s) BEFORE mutating `parts.headers` in place so LB policies
    // (cookie, header, ip_hash) always see the client's original headers.
    let tls = route.tls.as_ref().map(|t| t.current());
    let retries = &route.retries;
    let tries = retries.tries.unwrap_or(route.upstreams.len()).max(1);
    // Sent again after reaching an upstream: idempotent requests only,
    // unless allowed (nginx's proxy_next_upstream non_idempotent).
    let resend_allowed = retries.non_idempotent
        || matches!(
            parts.method,
            wafi_http_types::Method::GET
                | wafi_http_types::Method::HEAD
                | wafi_http_types::Method::OPTIONS
                | wafi_http_types::Method::PUT
                | wafi_http_types::Method::DELETE
                | wafi_http_types::Method::TRACE
        );
    let retry_on = |on: crate::config::RetryOn| retries.on.contains(&on);
    let may_retry = buffered.is_some()
        && tries > 1
        && !retries.on.is_empty()
        && (resend_allowed || retry_on(crate::config::RetryOn::ConnectFailure));
    let tries = if may_retry { tries } else { 1 };
    enum Upstreams {
        One(Arc<crate::sites::Upstream>),
        Many(Vec<Arc<crate::sites::Upstream>>),
    }
    let upstreams = {
        let pick = crate::balance::Pick {
            ip,
            headers: &parts.headers,
        };
        if (!may_retry && !route.has_upstream_bulkhead) || route.upstreams.len() <= 1 {
            let Some(upstream) = route.first_for(&pick) else {
                log.finish(&app, &site, 502, None, "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "upstream unavailable");
            };
            Upstreams::One(upstream)
        } else {
            let list = route.order_for(&pick);
            if list.is_empty() {
                log.finish(&app, &site, 502, None, "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "upstream unavailable");
            }
            Upstreams::Many(list)
        }
    };

    let inspect_responses = waf.is_some()
        && mode != Mode::Off
        && inspection.as_ref().is_some_and(|i| i.inspect_responses);
    let api_inspect_responses = api_wants_response_inspection(api.as_deref(), api_matched.as_ref());
    // Preserve client `parts.headers` whenever API security is enabled so BOLA
    // response provenance (`Cookie` session identity) and post-upstream
    // `SecurityEvent` logs see the original headers rather than an emptied map.
    let keep_original_headers = inspect_responses || route.balancer.is_cookie() || api.is_some();
    let mut headers = if keep_original_headers {
        upstream_headers(&app, &parts.headers, ip, &ctx.host, false)
    } else {
        prepare_upstream_headers_in_place(
            &app,
            &site,
            &mut parts.headers,
            ip,
            peer,
            peer_ip.as_ref(),
            &ctx.host,
        );
        std::mem::take(&mut parts.headers)
    };
    let path_and_query = uri.path_and_query().map_or("/", |p| p.as_str());
    let (target, stripped) = route.upstream_target(path_and_query);
    forwarded_prefix(&mut headers, stripped);
    if !site.rules.headers.request.is_empty() || !route.headers.request.is_empty() {
        crate::edge_guard::ensure_request_id(&mut ctx);
    }
    prepare(&app, &site, route, &ctx, &ctx.host, &parts, &mut headers);
    if inspect_responses || api_inspect_responses {
        // Enforce after request header rules so site/route header rules cannot
        // re-enable upstream compression when WAF or API response inspection is active.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }

    let track_in_flight = route.balancer.tracks_in_flight(route.upstreams.len());
    let first_byte = route.first_byte.unwrap_or(app.config.timeouts.first_byte());
    let first_byte = match route.total_timeout {
        Some(tot) => first_byte.min(tot),
        None => first_byte,
    };
    let trace = parts
        .extensions
        .get::<crate::trace::TraceContext>()
        .cloned();
    let retried = |reason: &str| {
        app.metrics
            .upstream_retries
            .with_label_values(&[site.name.as_str(), reason])
            .inc();
    };
    let mut attempt = 0;
    let mut upstream_cursor = 0usize;
    'attempts: while attempt < tries {
        // Select an upstream (acquiring its per-upstream bulkhead if configured;
        // spilling over only to healthy peers with spare capacity BEFORE sending
        // anything, and limiting half-open recovery probes to one concurrent request).
        let (upstream, upstream_permit, observed_gen, _half_open_permit) = match &upstreams {
            Upstreams::One(u) => {
                let (observed_gen, half_open) = match u.try_begin_attempt() {
                    Some(pair) => pair,
                    None => {
                        log.finish(&app, &site, 503, Some(&u.base), "rejected:half_open");
                        return shed_503(1, "upstream circuit recovering");
                    }
                };
                let perm = match &u.bulkhead {
                    Some(ubh) => match ubh.acquire().await {
                        Ok(p) => Some(p),
                        Err(_) => {
                            app.metrics
                                .bulkhead_rejected
                                .with_label_values(&[site.name.as_str(), "upstream"])
                                .inc();
                            log.finish(
                                &app,
                                &site,
                                503,
                                Some(&u.base),
                                "rejected:upstream_bulkhead",
                            );
                            return shed_503(
                                ubh.retry_after_secs(),
                                "upstream concurrency limit reached",
                            );
                        }
                    },
                    None => None,
                };
                (u, perm, observed_gen, half_open)
            }
            Upstreams::Many(list) => {
                let any_healthy = list.iter().any(|u| u.healthy());
                let mut chosen = None;
                for offset in 0..list.len() {
                    let idx = (upstream_cursor + offset) % list.len();
                    let cand = &list[idx];
                    if any_healthy && !cand.healthy() {
                        continue;
                    }
                    let Some((observed_gen, half_open)) = cand.try_begin_attempt() else {
                        continue;
                    };
                    match &cand.bulkhead {
                        Some(ubh) => {
                            if let Ok(p) = ubh.try_acquire() {
                                upstream_cursor = idx + 1;
                                chosen = Some((cand, Some(p), observed_gen, half_open));
                                break;
                            }
                        }
                        None => {
                            upstream_cursor = idx + 1;
                            chosen = Some((cand, None, observed_gen, half_open));
                            break;
                        }
                    }
                }
                match chosen {
                    Some(tuple) => tuple,
                    None => {
                        // Every eligible peer's bulkhead is immediately full (or
                        // all peers are currently running their half-open probe):
                        // wait on the primary eligible peer or shed 503.
                        let cand_idx = (0..list.len())
                            .map(|off| (upstream_cursor + off) % list.len())
                            .find(|&idx| !any_healthy || list[idx].healthy())
                            .unwrap_or(upstream_cursor % list.len());
                        let cand = &list[cand_idx];
                        upstream_cursor = cand_idx + 1;
                        let Some((observed_gen, half_open)) = cand.try_begin_attempt() else {
                            log.finish(&app, &site, 503, Some(&cand.base), "rejected:half_open");
                            return shed_503(1, "upstream circuit recovering");
                        };
                        match &cand.bulkhead {
                            Some(ubh) => match ubh.acquire().await {
                                Ok(p) => (cand, Some(p), observed_gen, half_open),
                                Err(_) => {
                                    app.metrics
                                        .bulkhead_rejected
                                        .with_label_values(&[site.name.as_str(), "upstream"])
                                        .inc();
                                    log.finish(
                                        &app,
                                        &site,
                                        503,
                                        Some(&cand.base),
                                        "rejected:upstream_bulkhead",
                                    );
                                    return shed_503(
                                        ubh.retry_after_secs(),
                                        "upstream concurrency limit reached",
                                    );
                                }
                            },
                            None => (cand, None, observed_gen, half_open),
                        }
                    }
                }
            }
        };
        attempt += 1;
        let attempt_start = Instant::now();
        // The full URL only where it is used.
        let url = if route.auth.is_some() || trace.is_some() || upstream.origin.is_none() {
            format!("{}{}", upstream.base, target)
        } else {
            String::new()
        };
        // Sent once more to the same upstream when it asks for a DPoP
        // nonce (buffered bodies only).
        let mut nonce_retry = buffered.is_some() && route.auth.is_some();
        let (sent, in_flight) = loop {
            let body = match (&buffered, streaming.take()) {
                // Empty: no allocation (an empty body boxes nothing).
                (Some(bytes), _) if bytes.is_empty() => Body::empty(),
                (Some(bytes), _) => Body::from(bytes.clone()),
                (None, Some(stream)) => stream,
                (None, None) => break 'attempts, // a streamed body cannot be replayed
            };
            // The last attempt takes the headers; earlier ones copy them.
            let mut headers = if attempt >= tries && !nonce_retry {
                std::mem::take(&mut headers)
            } else {
                headers.clone()
            };
            // Boxed and skipped without credentials: a token fetch is a
            // large future, kept out of every request's state.
            if route.auth.is_some()
                && !Box::pin(add_credentials(
                    &app,
                    &site,
                    route,
                    (parts.method.as_str(), &url),
                    &mut headers,
                ))
                .await
            {
                log.finish(&app, &site, 503, None, "upstream_auth_unavailable");
                return status(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream credentials unavailable",
                );
            }
            let span = client_span(
                &app,
                trace.as_ref(),
                parts.method.as_str(),
                &url,
                &mut headers,
            );
            let in_flight = crate::balance::InFlight::maybe(upstream, track_in_flight);
            let Some(origin) = upstream.origin.as_ref() else {
                log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
            };
            let Some(uri) = origin_form(origin, &target, &parts.uri) else {
                log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
            };
            sign_origin(
                &site,
                &mut headers,
                parts.method.as_str(),
                uri.path_and_query().map_or("/", |p| p.as_str()),
            );
            let mut request = wafi_http_types::Request::new(body);
            *request.method_mut() = parts.method.clone();
            *request.uri_mut() = uri;
            *request.headers_mut() = headers;
            if buffered.is_some()
                && attempt < tries
                && retry_on(crate::config::RetryOn::ConnectFailure)
            {
                // Another upstream comes next: fail over rather than wait
                // out `upstream_pool.connect_patience_ms` for this one.
                request
                    .extensions_mut()
                    .insert(wafi_http::client::h1::NoConnectPatience);
            }
            let connector = match &tls {
                Some(tls) => &tls.upstream,
                None => &app.upstream,
            };
            let wait = match route.total_timeout {
                Some(tot) => {
                    let rem = tot.saturating_sub(req_start.elapsed());
                    if rem.is_zero() {
                        log.finish(&app, &site, 504, Some(&upstream.base), "upstream_timeout");
                        return status(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
                    }
                    first_byte.min(rem)
                }
                None => first_byte,
            };
            let sent = timeout(
                wait,
                crate::upstream_pool::send_raw_proxied(connector, origin, request),
            )
            .await;
            if let Some((tracer, span)) = span {
                let status = match &sent {
                    Ok(Ok(r)) => Some(r.status().as_u16()),
                    _ => None,
                };
                tracer.finish_client(span, status, attempt as u32 - 1);
            }
            if let (Ok(Ok(resp)), Some(credentials)) = (&sent, &route.auth)
                && credentials.answered(&url, resp.status(), resp.headers())
                && std::mem::take(&mut nonce_retry)
            {
                continue;
            }
            break (sent, in_flight);
        };
        let can_retry = buffered.is_some() && attempt < tries;
        match sent {
            Ok(Ok(resp)) => {
                let code = resp.status().as_u16();
                let listed = retry_on(crate::config::RetryOn::Status5xx) && code >= 500
                    || code == 502 && retry_on(crate::config::RetryOn::Status502)
                    || code == 503 && retry_on(crate::config::RetryOn::Status503)
                    || code == 504 && retry_on(crate::config::RetryOn::Status504);
                if can_retry && resend_allowed && listed {
                    if matches!(code, 502..=504) {
                        let tripped = if app.config.circuit.consecutive_5xx > 0 {
                            upstream.record_failure(&app.config.circuit, &route.upstreams, true)
                        } else {
                            upstream.trip_within_ejection_cap(&app.config.circuit, &route.upstreams)
                        };
                        if tripped {
                            app.metrics
                                .upstream_circuit_trips
                                .with_label_values(&[
                                    site.name.as_str(),
                                    upstream.base.as_str(),
                                    "5xx",
                                ])
                                .inc();
                        }
                    }
                    retried(&code.to_string());
                    continue;
                }
                if matches!(code, 502..=504) && app.config.circuit.consecutive_5xx > 0 {
                    if upstream.record_failure(&app.config.circuit, &route.upstreams, true) {
                        app.metrics
                            .upstream_circuit_trips
                            .with_label_values(&[site.name.as_str(), upstream.base.as_str(), "5xx"])
                            .inc();
                    }
                } else {
                    let elapsed_us = attempt_start.elapsed().as_micros() as u64;
                    upstream.record_success(
                        observed_gen,
                        Some(elapsed_us),
                        app.config.circuit.slow_start_ms,
                    );
                    if let Some(p) = route_permit.as_mut() {
                        p.record_completion();
                    }
                }
                let code = resp.status();
                let (response_parts, response_body) = resp.into_parts();
                let mut response_body = response_body;
                let total_deadline = route.total_timeout.map(|tot| req_start + tot);
                response_body.apply_stream_timeouts(route.idle_timeout, total_deadline);
                // Hop-by-hop and Connection-nominated response headers were
                // already omitted during `send_raw_proxied` parsing.
                let principal_id = parts
                    .extensions
                    .get::<crate::ext::Principal>()
                    .map(|p| p.id.as_str());
                let (kept_log, inspected_api_body, headers) = match Box::pin(inspect_api_response(
                    &app,
                    &site,
                    api.as_ref(),
                    &upstream.base,
                    &mut ctx,
                    log,
                    parts.method.as_str(),
                    &parts.uri,
                    path,
                    &parts.headers,
                    principal_id,
                    api_matched.as_ref(),
                    code,
                    response_parts.headers,
                    response_body,
                ))
                .await
                {
                    Ok(ok) => ok,
                    Err(refused) => return refused,
                };
                log = kept_log;
                let out_body = match (&waf, &inspection) {
                    (Some(waf), Some(insp))
                        if inspect_responses && insp.inspects_headers(&headers) =>
                    {
                        crate::edge_guard::ensure_request_id(&mut ctx);
                        let waf_req_headers = parts
                            .extensions
                            .get::<WafWireHeaders>()
                            .map(|h| &h.0)
                            .unwrap_or(&parts.headers);
                        let head = RequestHead {
                            method: parts.method.as_str(),
                            uri: path_and_query,
                            version: crate::edge_guard::http_version(parts.version),
                            headers: waf_req_headers,
                            authority: parts.uri.authority().map(|a| a.as_str()),
                            peer: SocketAddr::new(ip, peer.port()),
                            scope: parts.extensions.get::<ScopeKey>(),
                        };
                        let request_body = waf_request_body
                            .as_ref()
                            .or(buffered.as_ref())
                            .cloned()
                            .unwrap_or_default();
                        let inspected = Box::pin(inspect_response(
                            &app,
                            waf,
                            mode,
                            (
                                &ctx,
                                &head,
                                &request_body,
                                &parts.uri,
                                parts.extensions.get::<crate::waf::PendingHead>(),
                            ),
                            code.as_u16(),
                            &headers,
                            inspected_api_body.into_axum_body(),
                            insp.response_limit_bytes,
                        ))
                        .await;
                        match inspected {
                            Ok(body) => Body::new(Held {
                                inner: body,
                                _held: (in_flight, route_permit.take(), upstream_permit),
                            }),
                            Err(denial) => {
                                log.finish(
                                    &app,
                                    &site,
                                    denial.status,
                                    Some(&upstream.base),
                                    "rejected:waf_response",
                                );
                                return status(
                                    StatusCode::from_u16(denial.status)
                                        .unwrap_or(StatusCode::FORBIDDEN),
                                    "response blocked by security policy",
                                );
                            }
                        }
                    }
                    _ => match inspected_api_body {
                        // Complete fast path: upstream already finished and
                        // returned its connection to the pool; skip both
                        // `StreamingBody` and `Held` boxing!
                        ApiInspectedBody::Upstream(
                            crate::upstream_pool::ResponseBody::Complete(Some(bytes)),
                        ) if !bytes.is_empty() => {
                            drop((in_flight, route_permit.take(), upstream_permit));
                            Body::from(bytes)
                        }
                        ApiInspectedBody::Upstream(
                            crate::upstream_pool::ResponseBody::Complete(_),
                        ) => {
                            drop((in_flight, route_permit.take(), upstream_permit));
                            Body::empty()
                        }
                        ApiInspectedBody::Upstream(
                            crate::upstream_pool::ResponseBody::Streaming(stream),
                        ) => Body::new(Held {
                            inner: *stream,
                            _held: (in_flight, route_permit.take(), upstream_permit),
                        }),
                        ApiInspectedBody::Reattached(body) => Body::new(Held {
                            inner: body,
                            _held: (in_flight, route_permit.take(), upstream_permit),
                        }),
                    },
                };
                log.set_attempts(attempt as u32);
                log.finish(
                    &app,
                    &site,
                    code.as_u16(),
                    Some(&upstream.base),
                    "completed",
                );
                let mut out = Response::new(out_body);
                *out.status_mut() = code;
                *out.headers_mut() = headers;
                if route.balancer.is_cookie()
                    && let Some(cookie) = route.balancer.set_cookie(
                        upstream,
                        &parts.headers,
                        app.config.tls.is_some(),
                    )
                {
                    out.headers_mut().append(header::SET_COOKIE, cookie);
                }
                return out;
            }
            Ok(Err(e)) => {
                if upstream.record_failure(&app.config.circuit, &route.upstreams, false) {
                    let reason = if e.is_connect() { "connect" } else { "error" };
                    app.metrics
                        .upstream_circuit_trips
                        .with_label_values(&[site.name.as_str(), upstream.base.as_str(), reason])
                        .inc();
                }
                tracing::warn!(site = %site.name, upstream = %upstream.base, error = %e, "upstream request failed");
                // Not connected: nothing was sent, any method may go on.
                // Dropped after connecting: idempotent ones only.
                let again = can_retry
                    && retry_on(crate::config::RetryOn::ConnectFailure)
                    && (e.is_connect() || resend_allowed);
                if again {
                    retried("connect_failure");
                    continue;
                }
                break;
            }
            Err(_) => {
                if upstream.record_failure(&app.config.circuit, &route.upstreams, false) {
                    app.metrics
                        .upstream_circuit_trips
                        .with_label_values(&[site.name.as_str(), upstream.base.as_str(), "timeout"])
                        .inc();
                }
                if can_retry && resend_allowed && retry_on(crate::config::RetryOn::Timeout) {
                    retried("timeout");
                    continue;
                }
                log.finish(&app, &site, 504, Some(&upstream.base), "upstream_timeout");
                return status(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
            }
        }
    }
    log.finish(&app, &site, 502, None, "upstream_error");
    status(StatusCode::BAD_GATEWAY, "upstream unavailable")
}

/// A request for files: GET and HEAD only; the route's prefix is taken
/// off the path (a route for /static/ with root /srv/static serves
/// /static/app.js from /srv/static/app.js).
async fn serve_files(
    app: &App,
    site: &Site,
    files: &crate::sites::Files,
    prefix: &str,
    req: Request,
    log: Logged,
) -> Response {
    if !matches!(
        *req.method(),
        wafi_http_types::Method::GET | wafi_http_types::Method::HEAD
    ) {
        log.finish(app, site, 405, None, "rejected:method");
        let mut response = status(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        response.headers_mut().insert(
            header::ALLOW,
            wafi_http_types::HeaderValue::from_static("GET, HEAD"),
        );
        return response;
    }
    let (mut parts, body) = req.into_parts();
    if prefix != "/" {
        let normalized = crate::sites::encode_uri_path_bytes(
            &crate::security::policy::normalize_path(parts.uri.path()),
        );
        let p = prefix.trim_end_matches('/');
        let rest = site.path_case.strip_prefix(&normalized, p).unwrap_or("/");
        let rest = if rest.starts_with('/') {
            rest.to_string()
        } else {
            format!("/{rest}")
        };
        let target = match parts.uri.query() {
            Some(q) => format!("{rest}?{q}"),
            None => rest,
        };
        match target.parse() {
            Ok(uri) => parts.uri = uri,
            Err(_) => {
                log.finish(app, site, 400, None, "rejected:path");
                return status(StatusCode::BAD_REQUEST, "bad path");
            }
        }
    }
    drop(body);
    let response = files
        .serve(
            &parts.method,
            parts.uri.path(),
            parts.uri.query(),
            &parts.headers,
        )
        .await;
    log.finish(app, site, response.status().as_u16(), None, "file");
    response
}

/// The WAF's body phase (with every earlier phase) for a request: the
/// denial, when it is refused.
async fn body_phase(
    app: &Arc<App>,
    ctx: &crate::security::RequestContext,
    waf: &Arc<crate::waf::Waf>,
    mode: Mode,
    parts: &wafi_http_types::request::Parts,
    peer: SocketAddr,
    (bytes, values): (&[u8], Option<&crate::waf::ProtocolValues>),
) -> Option<(String, crate::security::Denial)> {
    let uri = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let waf_req_headers = crate::waf::wire_headers(&parts.headers, &parts.extensions);
    let scope = parts.extensions.get::<ScopeKey>();
    let head = RequestHead {
        method: parts.method.as_str(),
        uri,
        version: crate::edge_guard::http_version(parts.version),
        headers: waf_req_headers,
        authority: parts.uri.authority().map(|a| a.as_str()),
        peer: SocketAddr::new(ctx.ip, peer.port()),
        scope,
    };
    let pending = parts.extensions.get::<crate::waf::PendingHead>();
    let verdict = match waf
        .check_body_after_offloaded_with(&head, bytes, pending, &waf_offload(app, ctx.ip), values)
        .await
    {
        Ok(verdict) => verdict?,
        Err(crate::compute::Busy(_)) => return waf_busy(app, mode),
    };
    let (tag, denial) = crate::edge_guard::waf_verdict(
        app,
        ctx,
        (mode, scope),
        &verdict,
        (parts.method.as_str(), &parts.uri, waf_req_headers),
        "waf",
    )
    .await;
    denial.map(|d| (tag, d))
}

/// The WAF's threads had no room for a large inspection: in block mode the
/// request is shed (503, as the other overload limits shed), as it cannot be
/// let through uninspected; in detect mode, which never blocks, it goes on.
/// `body` decoded from its Content-Encoding within `limit`, the ratio cap
/// `max_ratio` (`edge.max_decompression_ratio`) and `budget`
/// (`crate::coding`): `None` when it has none, so the body as sent is what
/// is inspected.
type Decoded = (Option<Vec<u8>>, Option<crate::bulkhead::MemoryPermit>);
fn decode_body(
    headers: &HeaderMap,
    body: &[u8],
    limit: usize,
    max_ratio: usize,
    budget: &Arc<crate::bulkhead::MemoryBudget>,
) -> Result<Decoded, crate::coding::CodingError> {
    crate::coding::decoded_with_budget(headers, body, limit, max_ratio, Some(budget)).map(
        |(out, permit)| match out {
            std::borrow::Cow::Borrowed(_) => (None, permit),
            std::borrow::Cow::Owned(decoded) => (Some(decoded), permit),
        },
    )
}

/// Where a WAF inspection of a body from `ip` runs: inline under
/// `edge.waf_offload_bytes`, else on the compute pool ([`crate::compute`])
/// under the client's fair share.
pub fn waf_offload(app: &App, ip: std::net::IpAddr) -> crate::compute::Offload {
    crate::compute::Offload::new(
        &app.compute.waf,
        app.config.edge.waf_offload_bytes,
        app.compute.client_key(ip),
    )
}

/// The compute pool refused a body's API-description check, which
/// did not run: the request is shed, as one whose body could not be decoded.
fn body_checks_busy(app: &App, site: &Site, log: Logged) -> Response {
    app.metrics
        .bulkhead_rejected
        .with_label_values(&[site.name.as_str(), "check_pool"])
        .inc();
    log.finish(app, site, 503, None, "rejected:check_busy");
    shed_503(1, "gateway busy")
}

/// One of the request-body checks, in the order they decide: the first
/// that refuses answers, and the rest do not run
/// (docs/performance/architecture.md §10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyCheck {
    /// The WAF's body phase (CRS's argument rules).
    Waf,
    /// `scan_uploads`: the body through the antivirus.
    Antivirus,
    /// The site's API description: the body against its operation.
    Api,
}

/// The request-body checks of one request: what each needs, and which are
/// configured. Only configured checks run, so a site without them pays
/// nothing.
struct BodyChecks<'a> {
    app: &'a Arc<App>,
    site: &'a Arc<Site>,
    parts: &'a wafi_http_types::request::Parts,
    peer: SocketAddr,
    ip: std::net::IpAddr,
    waf: Option<&'a Arc<crate::waf::Waf>>,
    mode: Mode,
    content_type: Option<&'a str>,
    multiple_content_types: bool,
    antivirus: Option<&'a crate::security::antivirus::AntivirusConfig>,
    api_operation: Option<&'a crate::api::ApiOperation>,
    /// The contract-free body check applies (a write without credentials
    /// on a site with API protection).
    api_generic_body: bool,
    /// Whether the body was read (otherwise the checks see an empty body,
    /// and the WAF's body phase runs only if the edge guard left it
    /// pending).
    body_read: bool,
    /// The GraphQL guard's values for the WAF (`GQL_ARGS`, `GQL_VARS`).
    protocol_values: Option<&'a crate::waf::ProtocolValues>,
    /// A GraphQL endpoint: a WAF refusal is a GraphQL-spec error.
    graphql: bool,
}

/// What a body check answers when it refuses (the response, already logged
/// and audited) or notes (an API-description violation, acted on after the
/// rest: refused in block mode, recorded in detect mode).
enum BodyAnswer {
    Refused(Response),
    Api(Vec<crate::api::ContractDeviation>),
}

/// One request's state as its body checks run: what they read, the request
/// context they audit with, and the log line the refusing check finishes.
struct BodyCx<'a> {
    checks: &'a BodyChecks<'a>,
    ctx: &'a mut RequestContext,
    /// Taken by the check that finishes the line (a refusal).
    log: Option<Logged>,
    body: &'a Bytes,
}

/// The request-body checks, by precedence (today's order: the WAF first, the
/// API description last). Each costs nothing on a request it is not
/// configured for.
static BODY_PIPELINE: std::sync::LazyLock<wafi_inspect::Pipeline<BodyCheck>> =
    std::sync::LazyLock::new(|| {
        wafi_inspect::Pipeline::new(
            vec![BodyCheck::Waf, BodyCheck::Antivirus, BodyCheck::Api],
            wafi_inspect::VerdictPolicy::default(),
        )
    });

impl<'a> wafi_inspect::Check<BodyCx<'a>> for BodyCheck {
    type Refusal = BodyAnswer;

    fn id(&self) -> &'static str {
        match self {
            BodyCheck::Waf => "waf",
            BodyCheck::Antivirus => "antivirus",
            BodyCheck::Api => "api",
        }
    }

    /// Which check's refusal answers when several would refuse: the order
    /// the gateway has always used (docs/performance/architecture.md §10).
    fn precedence(&self) -> wafi_inspect::Precedence {
        wafi_inspect::Precedence(match self {
            BodyCheck::Waf => 0,
            BodyCheck::Antivirus => 1,
            BodyCheck::Api => 2,
        })
    }

    fn enabled(&self, cx: &BodyCx<'a>) -> bool {
        let c = cx.checks;
        match self {
            // With no body read, the WAF's body phase runs only if the edge
            // guard left it pending.
            BodyCheck::Waf => {
                c.waf.is_some()
                    && c.mode != Mode::Off
                    && (c.body_read
                        || c.parts
                            .extensions
                            .get::<crate::edge_guard::WafBodyPending>()
                            .is_some())
            }
            BodyCheck::Antivirus => c.body_read && c.antivirus.is_some(),
            BodyCheck::Api => c.api_operation.is_some() || c.api_generic_body,
        }
    }

    async fn check(&self, cx: &mut BodyCx<'a>) -> wafi_inspect::Decision<BodyAnswer> {
        use wafi_inspect::Decision;
        let c = cx.checks;
        let (app, site, parts, ip, body) = (c.app, c.site, c.parts, c.ip, cx.body);
        match self {
            BodyCheck::Waf => {
                let waf = c.waf.expect("configured");
                crate::edge_guard::ensure_request_id(cx.ctx);
                if let Some((tag, denial)) = Box::pin(body_phase(
                    app,
                    cx.ctx,
                    waf,
                    c.mode,
                    parts,
                    c.peer,
                    (body, c.protocol_values),
                ))
                .await
                {
                    let mut log = cx.log.take().expect("one refusal finishes the line");
                    log.set_waf(tag);
                    log.finish(app, site, denial.status, None, "rejected:waf");
                    let response = if c.graphql {
                        graphql_denial(&denial)
                    } else {
                        crate::edge_guard::denial_response(&denial, None)
                    };
                    return Decision::Refuse(BodyAnswer::Refused(response));
                }
                Decision::Allow
            }
            BodyCheck::Antivirus => {
                let av = c.antivirus.expect("configured");
                // If multiple Content-Type headers were supplied, pass `None`
                // so `scan_body` scans the full raw body instead of trusting
                // only the first header's boundary parameter.
                let av_ct = (!c.multiple_content_types)
                    .then_some(c.content_type)
                    .flatten();
                match Box::pin(crate::security::antivirus::scan_body(av, av_ct, body)).await {
                    Ok(crate::security::antivirus::Scan::Clean) => Decision::Allow,
                    Ok(crate::security::antivirus::Scan::Infected { signature, part }) => {
                        tracing::warn!(%ip, site = %site.name, %signature, %part, "malware upload blocked");
                        let event = SecurityEvent::new(
                            cx.ctx,
                            parts.method.as_str(),
                            &parts.uri,
                            &parts.headers,
                            "block",
                            "antivirus",
                            403,
                        );
                        app.security
                            .refused(event.detail(format!("{signature} in {part}")), ip, true)
                            .await;
                        let log = cx.log.take().expect("one refusal finishes the line");
                        log.finish(app, site, 403, None, "rejected:malware");
                        Decision::Refuse(BodyAnswer::Refused(status(
                            StatusCode::FORBIDDEN,
                            "upload rejected: malware detected",
                        )))
                    }
                    Err(e) if av.fail_open => {
                        tracing::warn!(error = %format!("{e:#}"), "upload not scanned (antivirus unavailable; failing open)");
                        Decision::Allow
                    }
                    Err(e) => {
                        tracing::error!(error = %format!("{e:#}"), "upload refused: antivirus unavailable");
                        let log = cx.log.take().expect("one refusal finishes the line");
                        log.finish(app, site, 503, None, "rejected:antivirus_unavailable");
                        Decision::Refuse(BodyAnswer::Refused(status(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "uploads cannot be scanned right now; try again later",
                        )))
                    }
                }
            }
            BodyCheck::Api => {
                // The API-description check parses and walks the whole body:
                // a long one on the compute pool, as its WAF inspection (an
                // empty one inline). The contract-free check runs with it.
                let contract = c.api_operation.map(|op| {
                    (
                        Arc::clone(&op.operation),
                        op.path_values.clone(),
                        op.query_values.clone(),
                    )
                });
                let generic = c.api_generic_body.then(|| parts.method.as_str().to_owned());
                let (content_type, owned) = (c.content_type.map(str::to_owned), body.clone());
                let check = crate::compute::Offload::new(
                    &app.compute.check,
                    app.config.edge.waf_offload_bytes,
                    app.compute.client_key(ip),
                );
                match check
                    .run(owned.len(), move || {
                        let mut violations = contract.map_or_else(Vec::new, |(op, path, query)| {
                            op.evaluate_body_contract(
                                content_type.as_deref(),
                                &owned,
                                &path,
                                &query,
                            )
                        });
                        if let Some(method) = generic {
                            // Without credentials, by construction.
                            violations.extend(crate::api::generic::check_body(
                                &method,
                                false,
                                content_type.as_deref(),
                                &owned,
                            ));
                        }
                        violations
                    })
                    .await
                {
                    Ok(violations) if !violations.is_empty() => {
                        Decision::Note(BodyAnswer::Api(violations))
                    }
                    Ok(_) => Decision::Allow,
                    Err(crate::compute::Busy(_)) => {
                        let log = cx.log.take().expect("one refusal finishes the line");
                        Decision::Refuse(BodyAnswer::Refused(body_checks_busy(app, site, log)))
                    }
                }
            }
        }
    }
}

impl BodyChecks<'_> {
    /// Run the configured checks on `body` through the body-check pipeline
    /// ([`BODY_PIPELINE`]). `Err` is the response of the first that refused
    /// (logged and audited); `Ok` gives the log back with all API-description
    /// deviations to act on after the others (detect mode records them, block
    /// mode refuses).
    async fn run(
        &self,
        ctx: &mut RequestContext,
        log: Logged,
        body: &Bytes,
    ) -> Result<(Logged, Vec<crate::api::ContractDeviation>), Response> {
        let mut cx = BodyCx {
            checks: self,
            ctx,
            log: Some(log),
            body,
        };
        let run = BODY_PIPELINE.run(&mut cx).await;
        if let Some((_, answer)) = run.refused {
            return Err(match answer {
                BodyAnswer::Refused(response) => response,
                // An API violation is a note, never a refusal.
                BodyAnswer::Api(_) => unreachable!("the API check notes"),
            });
        }
        let violations = run
            .notes
            .into_iter()
            .find_map(|(_, answer)| match answer {
                BodyAnswer::Api(violations) => Some(violations),
                BodyAnswer::Refused(_) => None,
            })
            .unwrap_or_default();
        Ok((cx.log.expect("no refusal finished the line"), violations))
    }
}

/// A WAF refusal of a GraphQL request, as a GraphQL-spec error
/// (`{"errors":[...]}`, code `waf`).
fn graphql_denial(denial: &crate::security::Denial) -> Response {
    let mut response = crate::api::GraphQlRefusal {
        rule: "waf".to_string(),
        status: denial.status,
        message: "request blocked by security policy".to_string(),
        operation: None,
    }
    .into_response();
    if let Some(secs) = denial.retry_after {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, secs.into());
    }
    response
}

fn waf_busy(app: &App, mode: Mode) -> Option<(String, crate::security::Denial)> {
    app.metrics
        .bulkhead_rejected
        .with_label_values(&["waf", "waf_pool"])
        .inc();
    tracing::warn!(
        mode = mode.as_str(),
        "WAF threads busy: a large body was not inspected"
    );
    (mode == Mode::Block).then(|| {
        (
            "waf_busy".to_owned(),
            crate::security::Denial {
                status: 503,
                source: "waf",
                rule: Some("waf_busy".into()),
                action: "block",
                retry_after: Some(1),
            },
        )
    })
}

/// Whether API response inspection (`sensitive`, `writeOnly` BOPLA, or BOLA
/// provenance) may inspect the upstream response on this request, so we force
/// `Accept-Encoding: identity` upstream before forwarding.
fn api_wants_response_inspection(
    api: Option<&crate::api::SiteApi>,
    api_matched: Option<&crate::api::ApiOperation>,
) -> bool {
    api.is_some_and(|a| {
        a.sensitive.is_some()
            || api_matched.is_some_and(|m| {
                !m.operation.write_only_paths.is_empty()
                    || (a.bola.as_ref().is_some_and(|b| b.config.provenance)
                        && !m.operation.response_id_fields.is_empty())
            })
    })
}

/// Body returned from [`inspect_api_response`]: either the original/redacted
/// upstream [`ResponseBody`] or a re-attached stream (buffered prefix +
/// remaining chunks + any stream error) that still flows through WAF Phase 4
/// and sticky-session cookie handling.
enum ApiInspectedBody {
    Upstream(crate::upstream_pool::ResponseBody),
    Reattached(Body),
}

impl ApiInspectedBody {
    fn into_axum_body(self) -> Body {
        match self {
            Self::Upstream(rb) => crate::upstream_pool::into_axum_body(rb),
            Self::Reattached(body) => body,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn api_response_fail_closed(
    app: &App,
    site: &Site,
    upstream_base: &str,
    ctx: &mut RequestContext,
    log: Logged,
    req_method: &str,
    req_uri: &wafi_http_types::Uri,
    req_headers: &HeaderMap,
    status_code: StatusCode,
    rule: &str,
    log_reason: &str,
    detail: String,
    json_error: &'static str,
    json_kind: &str,
) -> Response {
    crate::edge_guard::ensure_request_id(ctx);
    let event = SecurityEvent::new(
        ctx,
        req_method,
        req_uri,
        req_headers,
        "block",
        "api",
        status_code.as_u16(),
    )
    .rule(rule)
    .detail(detail);
    app.security.refused(event, ctx.ip, false).await;
    log.finish(
        app,
        site,
        status_code.as_u16(),
        Some(upstream_base),
        log_reason,
    );
    if status_code == StatusCode::SERVICE_UNAVAILABLE {
        return shed_503(1, json_error);
    }
    (
        status_code,
        wafi_http::router::Json(wafi_common::json!({
            "error": json_error,
            "kind": json_kind,
        })),
    )
        .into_response()
}

/// Unified bounded API response inspection (#82 sensitive data + excessive data
/// exposure, #149/#169 `writeOnly` BOPLA + Object Provenance Bloom) shared by
/// both regular HTTP proxying (`handle_inner`) and non-101 WebSocket upgrade
/// rejections (`websocket`).
///
/// Guarantees:
/// - Incremental `app.body_budget` accounting on streaming response buffering
/// - Fail-closed `502`/`503` in enforcing (`Block`/`Redact`) modes on oversized
///   bodies, budget exhaustion, decompression failures, malformed JSON,
///   truncated depth/node walks, or compute pool overload
/// - CPU offloading of sensitive-data scanning onto `app.compute.check`
/// - Re-attached non-enforcing streams ALWAYS flow through WAF Phase 4 and
///   sticky-session cookies (never returning early)
#[allow(clippy::too_many_arguments)]
async fn inspect_api_response(
    app: &Arc<App>,
    site: &Arc<Site>,
    api: Option<&Arc<crate::api::SiteApi>>,
    upstream_base: &str,
    ctx: &mut RequestContext,
    log: Logged,
    req_method: &str,
    req_uri: &wafi_http_types::Uri,
    norm_path: &str,
    req_headers: &HeaderMap,
    principal_id: Option<&str>,
    api_matched: Option<&crate::api::ApiOperation>,
    code: StatusCode,
    mut headers: HeaderMap,
    response_body: crate::upstream_pool::ResponseBody,
) -> Result<(Logged, ApiInspectedBody, HeaderMap), Response> {
    let Some(api) = api else {
        return Ok((log, ApiInspectedBody::Upstream(response_body), headers));
    };

    // Inspect ALL Content-Type headers lossily so non-ASCII params or duplicate
    // Content-Type headers cannot mask JSON / NDJSON responses.
    let mut api_resp_ct: Option<String> = None;
    for v in headers.get_all(header::CONTENT_TYPE) {
        let s = String::from_utf8_lossy(v.as_bytes());
        if crate::api::is_json_content_type(&s) || crate::api::is_ndjson_content_type(&s) {
            api_resp_ct = Some(s.into_owned());
            break;
        }
    }
    let api_is_json_resp = api_resp_ct.is_some();
    if !api_is_json_resp {
        return Ok((log, ApiInspectedBody::Upstream(response_body), headers));
    }

    let api_want_sensitive = api.sensitive.as_ref().is_some_and(|s| s.should_sample());
    let api_want_contract_resp = api_matched.is_some_and(|m| {
        !m.operation.write_only_paths.is_empty()
            || (api.bola.as_ref().is_some_and(|b| b.config.provenance)
                && !m.operation.response_id_fields.is_empty()
                && code.is_success())
    });
    if !api_want_sensitive && !api_want_contract_resp {
        return Ok((log, ApiInspectedBody::Upstream(response_body), headers));
    }

    let ip = ctx.ip;
    let sensitive_enforcing = api_want_sensitive
        && api.sensitive.as_ref().is_some_and(|s| {
            matches!(
                s.config.mode,
                crate::api::SensitiveDataMode::Block | crate::api::SensitiveDataMode::Redact
            )
        });
    let write_only_blocking = api_matched.is_some_and(|m| !m.operation.write_only_paths.is_empty())
        && api
            .config
            .action_for(crate::api::DeviationKind::WriteOnlyDataExposure)
            == crate::api::Mode::Block;
    let fail_closed = sensitive_enforcing || write_only_blocking;

    let max_api_resp_bytes = api
        .sensitive
        .as_ref()
        .map_or(256 * 1024, |s| s.config.max_bytes.min(4 * 1024 * 1024));
    let content_len_too_large = headers.get_all(header::CONTENT_LENGTH).iter().any(|v| {
        v.to_str()
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .is_some_and(|n| n > max_api_resp_bytes)
    });

    let mut _stream_mem_permit: Option<crate::bulkhead::MemoryPermit> = None;
    let (raw_json_bytes, mut inspected_body): (Bytes, ApiInspectedBody) = match response_body {
        crate::upstream_pool::ResponseBody::Complete(None) => {
            return Ok((
                log,
                ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Complete(None)),
                headers,
            ));
        }
        crate::upstream_pool::ResponseBody::Complete(Some(b)) => {
            if b.len() > max_api_resp_bytes {
                if fail_closed {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "api_response_too_large",
                        "rejected:api_response_too_large",
                        format!(
                            "JSON response ({} bytes) exceeds API inspection limit ({max_api_resp_bytes} bytes)",
                            b.len()
                        ),
                        "response exceeds API inspection limit",
                        "sensitive_data",
                    )
                    .await);
                }
                return Ok((
                    log,
                    ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Complete(Some(
                        b,
                    ))),
                    headers,
                ));
            }
            (
                b.clone(),
                ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Complete(Some(b))),
            )
        }
        crate::upstream_pool::ResponseBody::Streaming(stream) => {
            if content_len_too_large {
                if fail_closed {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "api_response_too_large",
                        "rejected:api_response_too_large",
                        format!(
                            "JSON response Content-Length exceeds API inspection limit ({max_api_resp_bytes} bytes)"
                        ),
                        "response exceeds API inspection limit",
                        "sensitive_data",
                    )
                    .await);
                }
                return Ok((
                    log,
                    ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Streaming(
                        stream,
                    )),
                    headers,
                ));
            }
            let Some(mut mem_permit) = app.body_budget.try_reserve(0) else {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "memory"])
                    .inc();
                if fail_closed {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "api_response_memory_budget",
                        "rejected:memory_budget",
                        "API response inspection memory budget exhausted".to_string(),
                        "gateway body buffer capacity reached",
                        "sensitive_data",
                    )
                    .await);
                }
                return Ok((
                    log,
                    ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Streaming(
                        stream,
                    )),
                    headers,
                ));
            };
            use wafi_common::future::StreamExt;
            let mut s = crate::upstream_pool::into_axum_body(
                crate::upstream_pool::ResponseBody::Streaming(stream),
            )
            .into_data_stream();
            let mut buf = bytes::BytesMut::new();
            let mut done = false;
            let mut too_large = false;
            let mut budget_hit = false;
            let mut extra_chunk: Option<Bytes> = None;
            let mut stream_err: Option<wafi_http::Error> = None;
            loop {
                match timeout(app.config.timeouts.idle(), s.next()).await {
                    Ok(Some(Ok(chunk))) => {
                        let next_len = buf.len().saturating_add(chunk.len());
                        if next_len > max_api_resp_bytes {
                            too_large = true;
                            extra_chunk = Some(chunk);
                            break;
                        }
                        if next_len > mem_permit.reserved()
                            && !mem_permit.try_grow(next_len - mem_permit.reserved())
                        {
                            budget_hit = true;
                            extra_chunk = Some(chunk);
                            break;
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    Ok(None) => {
                        done = true;
                        break;
                    }
                    Ok(Some(Err(err))) => {
                        stream_err = Some(err);
                        break;
                    }
                    Err(_) => {
                        stream_err = Some(wafi_http::Error::new(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream response body idle timeout during API inspection",
                        )));
                        break;
                    }
                }
            }
            if done {
                let frozen = buf.freeze();
                _stream_mem_permit = Some(mem_permit);
                (
                    frozen.clone(),
                    ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Complete(Some(
                        frozen,
                    ))),
                )
            } else {
                if budget_hit {
                    app.metrics
                        .bulkhead_rejected
                        .with_label_values(&[site.name.as_str(), "memory"])
                        .inc();
                }
                if fail_closed {
                    if budget_hit {
                        return Err(api_response_fail_closed(
                            app,
                            site,
                            upstream_base,
                            ctx,
                            log,
                            req_method,
                            req_uri,
                            req_headers,
                            StatusCode::SERVICE_UNAVAILABLE,
                            "api_response_memory_budget",
                            "rejected:memory_budget",
                            "API response inspection memory budget exhausted".to_string(),
                            "gateway body buffer capacity reached",
                            "sensitive_data",
                        )
                        .await);
                    }
                    if too_large {
                        return Err(api_response_fail_closed(
                            app,
                            site,
                            upstream_base,
                            ctx,
                            log,
                            req_method,
                            req_uri,
                            req_headers,
                            StatusCode::BAD_GATEWAY,
                            "api_response_too_large",
                            "rejected:api_response_too_large",
                            format!(
                                "streaming JSON response exceeded API inspection limit ({max_api_resp_bytes} bytes)"
                            ),
                            "response exceeds API inspection limit",
                            "sensitive_data",
                        )
                        .await);
                    }
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "api_response_stream_error",
                        "rejected:api_response_stream_error",
                        "upstream JSON response stream failed during API inspection".to_string(),
                        "upstream response failed during API inspection",
                        "sensitive_data",
                    )
                    .await);
                }
                // Non-enforcing mode: re-attach buffered prefix + overflow chunk
                // + captured error + remaining stream and return to caller so
                // WAF Phase 4 and sticky-session cookies still run.
                let mut prefix_items: Vec<Result<Bytes, wafi_http::Error>> = Vec::with_capacity(3);
                if !buf.is_empty() {
                    prefix_items.push(Ok(buf.freeze()));
                }
                if let Some(ch) = extra_chunk {
                    prefix_items.push(Ok(ch));
                }
                if let Some(err) = stream_err {
                    prefix_items.push(Err(err));
                }
                let combined = wafi_common::future::stream::iter(prefix_items).chain(s);
                return Ok((
                    log,
                    ApiInspectedBody::Reattached(Body::from_stream(combined)),
                    headers,
                ));
            }
        }
    };

    // Decompress `gzip`/`deflate`/`br`/`zstd` upstream JSON responses strictly
    // (never truncating silently via prefix decode) within `app.body_budget`.
    let (_api_resp_permit, decoded_json): (
        Option<crate::bulkhead::MemoryPermit>,
        std::borrow::Cow<'_, [u8]>,
    ) = if !crate::coding::codings(&headers).is_empty() {
        match crate::coding::decoded_with_budget(
            &headers,
            &raw_json_bytes,
            max_api_resp_bytes,
            20,
            Some(&app.body_budget),
        ) {
            Ok((cow, permit)) => (permit, cow),
            Err(err) => {
                tracing::warn!(
                    %ip,
                    site = %site.name,
                    error = ?err,
                    "upstream compressed JSON response could not be decoded for API inspection"
                );
                if fail_closed {
                    let is_budget = matches!(err, crate::coding::CodingError::BudgetExceeded);
                    if is_budget {
                        app.metrics
                            .bulkhead_rejected
                            .with_label_values(&[site.name.as_str(), "memory"])
                            .inc();
                    }
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        if is_budget {
                            StatusCode::SERVICE_UNAVAILABLE
                        } else {
                            StatusCode::BAD_GATEWAY
                        },
                        "api_response_decode",
                        "rejected:api_response_decode",
                        format!("compressed JSON response failed decode: {}", err.message()),
                        if is_budget {
                            "gateway body buffer capacity reached"
                        } else {
                            "compressed response could not be inspected"
                        },
                        "sensitive_data",
                    )
                    .await);
                }
                return Ok((log, inspected_body, headers));
            }
        }
    } else {
        (None, std::borrow::Cow::Borrowed(raw_json_bytes.as_ref()))
    };
    let json_bytes: &[u8] = decoded_json.as_ref();

    // Normalized UTF-8 JSON bytes for BOLA provenance & `writeOnly` BOPLA.
    let normalized_utf8 = crate::api::sensitive::normalize_json_encoding(
        api_resp_ct.as_deref(),
        json_bytes,
        max_api_resp_bytes,
    );

    // 1. Feed per-session Object Provenance Bloom with issued IDs.
    if let (Some(matched), Some(bola), Ok(utf8_json)) = (api_matched, &api.bola, &normalized_utf8)
        && bola.config.provenance
        && code.is_success()
        && !matched.operation.response_id_fields.is_empty()
    {
        let cookie_hdr = crate::api::collect_cookie_header(req_headers);
        let actor = crate::api::ActorIdentity::resolve(
            principal_id,
            cookie_hdr.as_deref(),
            &bola.config.session_cookies,
            ip,
            ctx.ja4.as_deref(),
        );
        bola.record_issued_from_json(
            &actor,
            &matched.operation.response_id_fields,
            utf8_json.as_ref(),
            crate::security::state::now(),
        );
    }

    // 2. Check BOPLA `writeOnly: true` Excessive Data Exposure.
    if let Some(matched) = api_matched
        && !matched.operation.write_only_paths.is_empty()
    {
        let utf8_slice = match &normalized_utf8 {
            Ok(cow) => cow.as_ref(),
            Err(()) => {
                if write_only_blocking {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        crate::api::DeviationKind::WriteOnlyDataExposure.as_str(),
                        "rejected:api_response",
                        "unsupported or malformed JSON character encoding on writeOnly-protected endpoint".to_string(),
                        "response violates the API contract",
                        crate::api::DeviationKind::WriteOnlyDataExposure.as_str(),
                    )
                    .await);
                }
                json_bytes
            }
        };
        let devs = matched.operation.check_response_contract(
            code.as_u16(),
            api_resp_ct.as_deref(),
            Some(utf8_slice),
        );
        for dev in devs {
            if dev.kind != crate::api::DeviationKind::WriteOnlyDataExposure {
                continue;
            }
            let act = api.config.action_for(dev.kind);
            if act == crate::api::Mode::Off {
                continue;
            }
            if act == crate::api::Mode::Block {
                return Err(api_response_fail_closed(
                    app,
                    site,
                    upstream_base,
                    ctx,
                    log,
                    req_method,
                    req_uri,
                    req_headers,
                    StatusCode::BAD_GATEWAY,
                    dev.kind.as_str(),
                    "rejected:api_response",
                    dev.reason.clone(),
                    "response violates the API contract",
                    dev.kind.as_str(),
                )
                .await);
            }
            let security = app.security.clone();
            let site_owned = site.name.clone();
            let method_owned = req_method.to_string();
            let path_owned = norm_path.to_string();
            tokio::spawn(async move {
                security
                    .record_api_deviation(
                        &site_owned,
                        ip,
                        &method_owned,
                        &path_owned,
                        code.as_u16(),
                        dev,
                    )
                    .await;
            });
        }
    }

    // 3. Issue #82: JSON/NDJSON response sensitive-data scan (`log`/`redact`/`block`)
    //    offloaded onto `app.compute.check` + status-gated inventory merge & EWMA baseline.
    if api_want_sensitive && let Some(scanner) = api.sensitive.as_ref() {
        let api_arc = Arc::clone(api);
        let ct_owned = api_resp_ct.clone();
        let owned_json = Bytes::copy_from_slice(json_bytes);
        let check = crate::compute::Offload::new(
            &app.compute.check,
            app.config.edge.waf_offload_bytes,
            app.compute.client_key(ip),
        );
        let outcome = match check
            .run(owned_json.len(), move || {
                api_arc
                    .sensitive
                    .as_ref()
                    .expect("checked Some above")
                    .scan_response_bytes(ct_owned.as_deref(), &owned_json)
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(crate::compute::Busy(_)) => {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "waf_pool"])
                    .inc();
                if sensitive_enforcing {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "api_sensitive_busy",
                        "rejected:api_sensitive_busy",
                        "API response sensitive-data compute pool overloaded".to_string(),
                        "API response inspection overloaded",
                        "sensitive_data",
                    )
                    .await);
                }
                tracing::warn!(%ip, site = %site.name, "API sensitive-data compute pool busy; skipping log-mode scan");
                return Ok((log, inspected_body, headers));
            }
        };

        let summarize_hits = |hits: &[crate::api::SensitiveFieldHit]| -> String {
            let s: String = hits
                .iter()
                .take(8)
                .map(|h| format!("{}({})", h.path, h.kind))
                .collect::<Vec<_>>()
                .join(", ");
            s.chars().take(512).collect()
        };

        match outcome {
            crate::api::ResponseScanOutcome::Empty => {}
            crate::api::ResponseScanOutcome::TooLarge => {
                if sensitive_enforcing {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "sensitive_data_too_large",
                        "rejected:api_sensitive_data",
                        "JSON response exceeded sensitive-data scanner byte limit".to_string(),
                        "response blocked due to sensitive data policy",
                        "sensitive_data",
                    )
                    .await);
                }
            }
            crate::api::ResponseScanOutcome::MalformedJson { raw_hits } => {
                if !raw_hits.is_empty() {
                    api.inventory.record_sensitive_fields_for_status(
                        api.config.max_endpoints,
                        req_method,
                        norm_path,
                        code.as_u16(),
                        &raw_hits,
                    );
                }
                let summary_fields = summarize_hits(&raw_hits);
                if sensitive_enforcing {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "sensitive_data_malformed_json",
                        "rejected:api_sensitive_data",
                        if summary_fields.is_empty() {
                            "malformed or unsupported-encoding JSON response blocked by sensitive data policy".to_string()
                        } else {
                            format!("malformed JSON response with sensitive patterns blocked: {summary_fields}")
                        },
                        "response blocked due to sensitive data policy",
                        "sensitive_data",
                    )
                    .await);
                } else if !raw_hits.is_empty() {
                    let security = app.security.clone();
                    let site_owned = site.name.clone();
                    let method_owned = req_method.to_string();
                    let path_owned = norm_path.to_string();
                    tokio::spawn(async move {
                        security.audit.record(SecurityEvent {
                            ts: wafi_common::util::unix_now(),
                            action: "detect".into(),
                            source: "api".into(),
                            rule: Some("sensitive_data".into()),
                            client_ip: ip.to_string(),
                            site: Some(site_owned),
                            method: method_owned,
                            path: path_owned.chars().take(200).collect(),
                            status: code.as_u16(),
                            detail: Some(format!(
                                "sensitive data observed in malformed JSON response: {summary_fields}"
                            )),
                            ..Default::default()
                        });
                    });
                }
            }
            crate::api::ResponseScanOutcome::Scanned(scan) => {
                let op_tpl = api_matched
                    .as_ref()
                    .map(|m| m.operation.template.clone())
                    .unwrap_or_else(|| crate::api::template(norm_path));
                let actor_label = principal_id
                    .map(|p| format!("principal:{p}"))
                    .unwrap_or_else(|| ip.to_string());

                // Only train/trigger excessive record-count baselines on 2xx responses
                // so unauthenticated 404/4xx JSON error probes cannot poison baselines.
                if code.is_success()
                    && let Some(excessive) = scanner.observe_record_count(
                        req_method,
                        &op_tpl,
                        &actor_label,
                        scan.max_array_len,
                    )
                {
                    let detail = excessive.detail();
                    let security = app.security.clone();
                    let site_owned = site.name.clone();
                    let method_owned = req_method.to_string();
                    let path_owned = norm_path.to_string();
                    tokio::spawn(async move {
                        tracing::warn!(%ip, site = %site_owned, %detail, "API excessive data exposure");
                        security.audit.record(SecurityEvent {
                            ts: wafi_common::util::unix_now(),
                            action: "detect".into(),
                            source: "api".into(),
                            rule: Some("api:excessive_data".into()),
                            client_ip: ip.to_string(),
                            site: Some(site_owned),
                            method: method_owned,
                            path: path_owned.chars().take(200).collect(),
                            status: code.as_u16(),
                            detail: Some(detail),
                            ..Default::default()
                        });
                        security.signal(ip, "api:excessive_data").await;
                    });
                }

                if !scan.hits.is_empty() {
                    api.inventory.record_sensitive_fields_for_status(
                        api.config.max_endpoints,
                        req_method,
                        norm_path,
                        code.as_u16(),
                        &scan.hits,
                    );
                }

                // Fail closed when enforcing (`Block`/`Redact`) if the JSON
                // traversal hit its depth or node ceiling and could not inspect
                // the entire payload.
                if scan.truncated
                    && sensitive_enforcing
                    && (scan.hits.is_empty()
                        || scanner.config.mode == crate::api::SensitiveDataMode::Redact)
                {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "sensitive_data_truncated",
                        "rejected:api_sensitive_data",
                        "JSON response exceeded sensitive-data inspection depth or node budget"
                            .to_string(),
                        "response blocked due to sensitive data policy",
                        "sensitive_data",
                    )
                    .await);
                }

                if !scan.hits.is_empty() {
                    let summary_fields = summarize_hits(&scan.hits);
                    match scanner.config.mode {
                        crate::api::SensitiveDataMode::Block => {
                            return Err(api_response_fail_closed(
                                app,
                                site,
                                upstream_base,
                                ctx,
                                log,
                                req_method,
                                req_uri,
                                req_headers,
                                StatusCode::BAD_GATEWAY,
                                "sensitive_data",
                                "rejected:api_sensitive_data",
                                format!(
                                    "sensitive data blocked in JSON response: {summary_fields}"
                                ),
                                "response blocked due to sensitive data policy",
                                "sensitive_data",
                            )
                            .await);
                        }
                        crate::api::SensitiveDataMode::Redact => {
                            let Some(redacted) = scan.redacted_body else {
                                return Err(api_response_fail_closed(
                                    app,
                                    site,
                                    upstream_base,
                                    ctx,
                                    log,
                                    req_method,
                                    req_uri,
                                    req_headers,
                                    StatusCode::BAD_GATEWAY,
                                    "sensitive_data_redact_failed",
                                    "rejected:api_sensitive_data",
                                    format!(
                                        "sensitive data detected but redaction serialization failed: {summary_fields}"
                                    ),
                                    "response blocked due to sensitive data policy",
                                    "sensitive_data",
                                )
                                .await);
                            };
                            headers.remove(header::CONTENT_ENCODING);
                            if let Ok(len_v) = HeaderValue::from_str(&redacted.len().to_string()) {
                                headers.insert(header::CONTENT_LENGTH, len_v);
                            }
                            if let Some(ct) = api_resp_ct.as_deref() {
                                let ct_low = ct.to_ascii_lowercase();
                                if ct_low.contains("charset=") && !ct_low.contains("utf-8") {
                                    let normalized_ct = if crate::api::is_ndjson_content_type(ct) {
                                        "application/x-ndjson; charset=utf-8"
                                    } else {
                                        "application/json; charset=utf-8"
                                    };
                                    headers.insert(
                                        header::CONTENT_TYPE,
                                        HeaderValue::from_static(normalized_ct),
                                    );
                                }
                            }
                            inspected_body = ApiInspectedBody::Upstream(
                                crate::upstream_pool::ResponseBody::Complete(Some(Bytes::from(
                                    redacted,
                                ))),
                            );
                            let security = app.security.clone();
                            let site_owned = site.name.clone();
                            let method_owned = req_method.to_string();
                            let path_owned = norm_path.to_string();
                            tokio::spawn(async move {
                                security.audit.record(SecurityEvent {
                                    ts: wafi_common::util::unix_now(),
                                    action: "redact".into(),
                                    source: "api".into(),
                                    rule: Some("sensitive_data".into()),
                                    client_ip: ip.to_string(),
                                    site: Some(site_owned),
                                    method: method_owned,
                                    path: path_owned.chars().take(200).collect(),
                                    status: code.as_u16(),
                                    detail: Some(format!(
                                        "redacted sensitive JSON fields: {summary_fields}"
                                    )),
                                    ..Default::default()
                                });
                            });
                        }
                        crate::api::SensitiveDataMode::Detect
                        | crate::api::SensitiveDataMode::Off => {
                            let security = app.security.clone();
                            let site_owned = site.name.clone();
                            let method_owned = req_method.to_string();
                            let path_owned = norm_path.to_string();
                            tokio::spawn(async move {
                                security.audit.record(SecurityEvent {
                                    ts: wafi_common::util::unix_now(),
                                    action: "detect".into(),
                                    source: "api".into(),
                                    rule: Some("sensitive_data".into()),
                                    client_ip: ip.to_string(),
                                    site: Some(site_owned),
                                    method: method_owned,
                                    path: path_owned.chars().take(200).collect(),
                                    status: code.as_u16(),
                                    detail: Some(format!(
                                        "sensitive data observed in JSON response: {summary_fields}"
                                    )),
                                    ..Default::default()
                                });
                            });
                        }
                    }
                }
            }
        }
    }

    Ok((log, inspected_body, headers))
}

/// Buffer up to `limit` bytes of a response and run the CRS response rules
/// over them. Returns the body to send (the inspected prefix followed by the
/// rest, unbuffered) or the denial.
#[allow(clippy::too_many_arguments)]
async fn inspect_response(
    app: &App,
    waf: &Arc<crate::waf::Waf>,
    mode: Mode,
    request: (
        &RequestContext,
        &RequestHead<'_>,
        &Bytes,
        &wafi_http_types::Uri,
        Option<&crate::waf::PendingHead>,
    ),
    status_code: u16,
    headers: &HeaderMap,
    response: Body,
    limit: usize,
) -> Result<Body, crate::security::Denial> {
    use wafi_common::future::StreamExt;
    let (ctx, head, request_body, uri, pending) = request;
    let mut stream = response.into_data_stream();
    let mut prefix = bytes::BytesMut::new();
    let mut complete = false;
    let mut stream_err: Option<wafi_http::Error> = None;
    while prefix.len() < limit {
        match timeout(app.config.timeouts.idle(), stream.next()).await {
            Ok(Some(Ok(chunk))) => prefix.extend_from_slice(&chunk),
            Ok(None) => {
                complete = true;
                break;
            }
            Ok(Some(Err(err))) => {
                stream_err = Some(err);
                break;
            }
            Err(_) => {
                stream_err = Some(wafi_http::Error::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream response body idle timeout during inspection",
                )));
                break;
            }
        }
    }
    let prefix = prefix.freeze();
    // Even though `Accept-Encoding: identity` is sent upstream, some origins
    // still return compressed responses; decode up to `limit` output bytes
    // (honoring `ProcessPartial` and `app.body_budget`) before Phase 4
    // scanning, and strip `Content-Encoding` from the header copy passed to
    // the WAF so OWASP CRS rule 950020 does not skip Phase 4 rules on the
    // already-decompressed body.
    let mut waf_headers_owned: Option<HeaderMap> = None;
    let (_resp_decoded_permit, inspected_resp_body): (
        Option<crate::bulkhead::MemoryPermit>,
        std::borrow::Cow<'_, [u8]>,
    ) = if !prefix.is_empty() && !crate::coding::codings(headers).is_empty() {
        match crate::coding::decoded_prefix_with_budget(
            headers,
            &prefix,
            limit,
            complete,
            Some(&app.body_budget),
        ) {
            Ok((cow, permit)) => {
                let mut cloned = headers.clone();
                cloned.remove(header::CONTENT_ENCODING);
                waf_headers_owned = Some(cloned);
                (permit, cow)
            }
            Err(err) => {
                tracing::warn!(
                    ip = %ctx.ip,
                    site = ?ctx.site,
                    mode = mode.as_str(),
                    error = ?err,
                    request_id = %ctx.request_id,
                    "upstream compressed response could not be decoded for WAF inspection"
                );
                if mode == Mode::Block {
                    let status = if matches!(err, crate::coding::CodingError::BudgetExceeded) {
                        StatusCode::SERVICE_UNAVAILABLE.as_u16()
                    } else {
                        StatusCode::BAD_GATEWAY.as_u16()
                    };
                    return Err(crate::security::Denial {
                        status,
                        source: "waf_response",
                        rule: Some("uninspectable_response_encoding".into()),
                        action: "block",
                        retry_after: None,
                    });
                }
                (None, std::borrow::Cow::Borrowed(&[]))
            }
        }
    } else {
        (None, std::borrow::Cow::Borrowed(&prefix))
    };
    let waf_headers = waf_headers_owned.as_ref().unwrap_or(headers);
    let verdict = match waf
        .check_response_offloaded(
            head,
            request_body,
            (status_code, waf_headers, &inspected_resp_body),
            pending,
            &waf_offload(app, ctx.ip),
        )
        .await
    {
        Ok(verdict) => verdict,
        // As a request body the compute pool had no room for: refused in
        // block mode, let through in detect mode.
        Err(crate::compute::Busy(_)) => match waf_busy(app, mode) {
            Some((_, denial)) => return Err(denial),
            None => None,
        },
    };
    if let Some(verdict) = verdict {
        let (_, denial) = crate::edge_guard::waf_verdict(
            app,
            ctx,
            (mode, head.scope),
            &verdict,
            (head.method, uri, head.headers),
            "waf_response",
        )
        .await;
        if let Some(denial) = denial {
            return Err(denial);
        }
    }
    if complete {
        return Ok(Body::from(prefix));
    }
    if let Some(err) = stream_err {
        let mut items: Vec<Result<Bytes, wafi_http::Error>> = Vec::with_capacity(2);
        if !prefix.is_empty() {
            items.push(Ok(prefix));
        }
        items.push(Err(err));
        return Ok(Body::from_stream(wafi_common::future::stream::iter(items)));
    }
    let first = wafi_common::future::stream::once(async move { Ok::<_, wafi_http::Error>(prefix) });
    Ok(Body::from_stream(first.chain(stream)))
}

/// WebSocket: forward the upgrade handshake, then splice the two sockets.
#[allow(clippy::too_many_arguments)]
async fn websocket(
    app: Arc<App>,
    site: Arc<Site>,
    route: &ProxyRoute,
    ctx: &mut RequestContext,
    peer: SocketAddr,
    inspect: Option<MessageInspection>,
    site_inspection: Option<Arc<crate::security::policy::SitePolicy>>,
    waf: Option<Arc<crate::waf::Waf>>,
    mode: Mode,
    host: String,
    mut req: Request,
    mut log: Logged,
) -> Response {
    let ip = ctx.ip;
    let route_permit = match &route.bulkhead {
        Some(bh) => match bh.acquire().await {
            Ok(permit) => Some(permit),
            Err(reason) => {
                let scope = match reason {
                    crate::bulkhead::RejectReason::Saturated => "route",
                    crate::bulkhead::RejectReason::Adaptive => "adaptive",
                };
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), scope])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:bulkhead");
                return shed_503(bh.retry_after_secs(), "upstream concurrency limit reached");
            }
        },
        None => None,
    };
    let pick = crate::balance::Pick {
        ip,
        headers: req.headers(),
    };
    let Some(upstream) = route.first_for(&pick) else {
        log.finish(&app, &site, 502, None, "upstream_error");
        return status(StatusCode::BAD_GATEWAY, "no upstream");
    };
    let (observed_gen, _half_open) = match upstream.try_begin_attempt() {
        Some(pair) => pair,
        None => {
            log.finish(&app, &site, 503, Some(&upstream.base), "rejected:half_open");
            return shed_503(1, "upstream circuit recovering");
        }
    };
    let Some(origin) = upstream.origin.as_ref() else {
        log.finish(
            &app,
            &site,
            502,
            Some(&upstream.base),
            "websocket_unsupported_upstream",
        );
        return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
    };
    let tls = route.tls.as_ref().map(|t| t.current());
    let connector = match &tls {
        Some(tls) => &tls.upstream,
        None => &app.upstream,
    };
    let Some(client_upgrade) = req
        .extensions_mut()
        .remove::<wafi_http::server::h1::OnUpgrade>()
    else {
        log.finish(
            &app,
            &site,
            426,
            Some(&upstream.base),
            "websocket_upgrade_unavailable",
        );
        return status(
            StatusCode::UPGRADE_REQUIRED,
            "upgrade not supported on this transport",
        );
    };
    let Some(ws_key) = extract_websocket_key(req.headers()).map(str::to_owned) else {
        log.finish(
            &app,
            &site,
            400,
            Some(&upstream.base),
            "invalid_websocket_key",
        );
        return status(StatusCode::BAD_REQUEST, "invalid WebSocket upgrade key");
    };
    let expected_accept =
        wafi_http::ws::accept_key(ws_key.as_bytes(), wafi_modsec::transformations::sha1);
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let (target, stripped) = route.upstream_target(&path_and_query);
    let Some(uri) = origin_form(origin, &target, req.uri()) else {
        log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
        return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
    };
    // Strip all client hop-by-hop and Connection-nominated headers, then emit
    // normalized WebSocket upgrade headers so neither multi-protocol upgrades
    // nor Connection-header smuggling can reach the upstream.
    let mut headers = upstream_headers(&app, req.headers(), ip, &host, false);
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    let api_matched = req.extensions().get::<crate::api::ApiOperation>().cloned();
    let inspect_responses = waf.is_some()
        && mode != Mode::Off
        && site_inspection
            .as_ref()
            .is_some_and(|i| i.inspect_responses);
    let api = site_inspection.as_ref().and_then(|i| i.api.clone());
    let api_inspect_responses = api_wants_response_inspection(api.as_deref(), api_matched.as_ref());
    forwarded_prefix(&mut headers, stripped);
    let (parts, body) = req.into_parts();
    prepare(&app, &site, route, ctx, &host, &parts, &mut headers);
    if inspect_responses || api_inspect_responses {
        // Enforce after request header rules so a non-101 rejection response is
        // uncompressed for WAF and API response inspection.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }
    if inspect.is_some() {
        // Enforce after request header rules so permessage-deflate cannot be
        // re-enabled when WebSocket message inspection is active.
        headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    }
    let req = Request::from_parts(parts, body);
    let url = format!("{}{}", upstream.base, target);
    if !add_credentials(&app, &site, route, ("GET", &url), &mut headers).await {
        log.finish(
            &app,
            &site,
            503,
            Some(&upstream.base),
            "upstream_auth_unavailable",
        );
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream credentials unavailable",
        );
    }
    let target_str = uri.path_and_query().map_or("/", |p| p.as_str());
    sign_origin(&site, &mut headers, "GET", target_str);

    let upgrade_result = match timeout(
        app.config.timeouts.first_byte(),
        crate::upstream_pool::upgrade(connector, origin, target_str, &headers),
    )
    .await
    {
        Ok(Ok(res)) => {
            upstream.record_success(observed_gen, None, app.config.circuit.slow_start_ms);
            res
        }
        Ok(Err(e)) => {
            if e.is_connect() {
                upstream.record_failure(&app.config.circuit, &route.upstreams, false);
            }
            log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
            return status(
                StatusCode::BAD_GATEWAY,
                "upstream did not answer the upgrade",
            );
        }
        Err(_) => {
            upstream.record_failure(&app.config.circuit, &route.upstreams, false);
            log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
            return status(
                StatusCode::BAD_GATEWAY,
                "upstream did not answer the upgrade",
            );
        }
    };
    let (upstream_headers, mut upstream_io) = match upgrade_result {
        crate::upstream_pool::UpgradeOutcome::Upgraded { headers, stream } => (headers, stream),
        crate::upstream_pool::UpgradeOutcome::Rejected(rejected) => {
            // The upstream refused the upgrade; relay its answer through the
            // same hop-by-hop stripping, API response inspection (#82/#149/#169),
            // bounded WAF response inspection, and streaming body path as
            // regular HTTP proxying (never unbounded `.collect().await`).
            let code = rejected.status();
            let (rejected_parts, rejected_body) = rejected.into_parts();
            let mut resp_headers = rejected_parts.headers;
            strip_hop_by_hop(&mut resp_headers);
            let principal_id = req
                .extensions()
                .get::<crate::ext::Principal>()
                .map(|p| p.id.as_str());
            let norm_path = crate::security::policy::normalize_path(req.uri().path());
            let (kept_log, inspected_api_body, resp_headers) = match Box::pin(inspect_api_response(
                &app,
                &site,
                api.as_ref(),
                &upstream.base,
                ctx,
                log,
                req.method().as_str(),
                req.uri(),
                &norm_path,
                req.headers(),
                principal_id,
                api_matched.as_ref(),
                code,
                resp_headers,
                rejected_body,
            ))
            .await
            {
                Ok(ok) => ok,
                Err(refused) => return refused,
            };
            log = kept_log;
            let stream_body = inspected_api_body.into_axum_body();
            let out_body = match (&waf, &site_inspection) {
                (Some(waf), Some(insp))
                    if inspect_responses && insp.inspects_headers(&resp_headers) =>
                {
                    let waf_req_headers = req
                        .extensions()
                        .get::<WafWireHeaders>()
                        .map(|h| &h.0)
                        .unwrap_or_else(|| req.headers());
                    let head = RequestHead {
                        method: req.method().as_str(),
                        uri: &path_and_query,
                        version: crate::edge_guard::http_version(req.version()),
                        headers: waf_req_headers,
                        authority: req.uri().authority().map(|a| a.as_str()),
                        peer: SocketAddr::new(ip, peer.port()),
                        scope: req.extensions().get::<ScopeKey>(),
                    };
                    let empty_body = Bytes::new();
                    match Box::pin(inspect_response(
                        &app,
                        waf,
                        mode,
                        (
                            ctx,
                            &head,
                            &empty_body,
                            req.uri(),
                            req.extensions().get::<crate::waf::PendingHead>(),
                        ),
                        code.as_u16(),
                        &resp_headers,
                        stream_body,
                        insp.response_limit_bytes,
                    ))
                    .await
                    {
                        Ok(body) => body,
                        Err(denial) => {
                            log.finish(
                                &app,
                                &site,
                                denial.status,
                                Some(&upstream.base),
                                "rejected:waf_response",
                            );
                            return status(
                                StatusCode::from_u16(denial.status)
                                    .unwrap_or(StatusCode::FORBIDDEN),
                                "response blocked by security policy",
                            );
                        }
                    }
                }
                _ => stream_body,
            };
            log.finish(
                &app,
                &site,
                code.as_u16(),
                Some(&upstream.base),
                "completed",
            );
            let mut out = Response::new(out_body);
            *out.status_mut() = code;
            *out.headers_mut() = resp_headers;
            return out;
        }
    };
    let mut valid_accept = false;
    {
        let mut iter = upstream_headers
            .get_all(header::SEC_WEBSOCKET_ACCEPT)
            .iter();
        if let Some(first) = iter.next()
            && iter.next().is_none()
            && first.as_bytes() == expected_accept.as_bytes()
        {
            valid_accept = true;
        }
    }
    if !has_connection_upgrade(&upstream_headers)
        || !is_strict_websocket_upgrade(&upstream_headers)
        || !valid_accept
        || upstream_headers.contains_key(header::CONTENT_LENGTH)
        || upstream_headers.contains_key(header::TRANSFER_ENCODING)
    {
        drop(upstream_io);
        log.finish(
            &app,
            &site,
            502,
            Some(&upstream.base),
            "invalid_upgrade_response",
        );
        return status(
            StatusCode::BAD_GATEWAY,
            "upstream returned invalid WebSocket upgrade response",
        );
    }
    let mut resp_headers = upstream_headers;
    strip_hop_by_hop(&mut resp_headers);
    resp_headers.remove(header::CONTENT_LENGTH);
    resp_headers.remove(header::TRANSFER_ENCODING);
    // With message inspection the upstream was asked for no extension (so
    // its messages arrive uncompressed); towards the client the gateway
    // answers permessage-deflate itself when the site allows it, inflating
    // what the client compresses so it can be inspected.
    let deflate = inspect
        .as_ref()
        .filter(|i| i.rules.compression)
        .and_then(|_| negotiate_deflate(req.headers()));
    if inspect.is_some() {
        resp_headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
        if let Some((value, _)) = &deflate {
            resp_headers.insert(header::SEC_WEBSOCKET_EXTENSIONS, value.clone());
        }
    }
    let deflate = deflate.map(|(_, agreed)| agreed);
    resp_headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    resp_headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    if let Ok(accept_val) = HeaderValue::from_str(&expected_accept) {
        resp_headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept_val);
    }
    let mut out = Response::new(Body::empty());
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *out.headers_mut() = resp_headers;
    let base = upstream.base.clone();
    let ctx = ctx.clone();
    let (uri, headers, scope) = (
        req.uri().clone(),
        crate::waf::wire_headers(req.headers(), req.extensions()).clone(),
        req.extensions().get::<ScopeKey>().cloned(),
    );
    tokio::spawn(async move {
        let _route_permit = route_permit;
        match client_upgrade.upgraded().await {
            Ok(mut client) => {
                let outcome = match inspect {
                    Some(inspect) => {
                        relay_messages(
                            &app,
                            &ctx,
                            (&uri, &headers, scope.as_ref()),
                            inspect,
                            deflate,
                            client,
                            upstream_io,
                        )
                        .await
                    }
                    None => {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream_io).await;
                        "completed"
                    }
                };
                log.finish(&app, &site, 101, Some(&base), outcome);
            }
            Err(e) => {
                tracing::warn!(error = %e, "WebSocket upgrade failed");
                log.finish(&app, &site, 502, Some(&base), "upgrade_failed");
            }
        }
    });
    out
}

/// How a site's WebSocket messages are checked.
struct MessageInspection {
    rules: crate::security::policy::WebSocketInspection,
    /// The WAF, when messages are to be run through it.
    waf: Option<Arc<crate::waf::Waf>>,
    mode: Mode,
}

/// A client message the site's rules refuse: close code and reason, and the
/// WAF's verdict when the WAF refused it. A message of
/// `edge.waf_offload_bytes` or more is judged on the compute pool
/// ([`crate::compute`]), as request bodies are: inline, a long message (its
/// JSON parse and the CRS rules) held up every connection of the core.
/// `Err(Busy)`: the threads' queue was full and the message was not judged.
///
/// The opcode is the client's claim: a binary message that is valid UTF-8 is
/// judged as text, and with `binary = "waf"` any other is too, each invalid
/// sequence read as U+FFFD (every ASCII byte stays as the upstream may read
/// it). With `binary = "limits"` those others are not judged, and in the
/// ones judged each control character (NUL among them) is read as a space:
/// binary protocols carry them as data, and the CRS would refuse them as
/// invalid characters (920270) rather than as attack text, which stays in
/// place.
async fn message_violation(
    inspect: &MessageInspection,
    head: &RequestHead<'_>,
    message: &wafi_http::ws::Message,
    offload: &crate::compute::Offload,
) -> Result<Option<(u16, String, Option<crate::waf::Verdict>)>, crate::compute::Busy> {
    use crate::security::policy::BinaryMessages;
    use std::borrow::Cow;
    use wafi_http::ws::Message;
    if matches!(message, Message::Binary(_)) && !inspect.rules.allow_binary {
        return Ok(Some((
            1003,
            "binary messages are not accepted".into(),
            None,
        )));
    }
    let Some(waf) = inspect.waf.as_ref() else {
        return Ok(None);
    };
    let text = match message {
        Message::Text(text) => Cow::Borrowed(text.as_str()),
        Message::Binary(data) => match std::str::from_utf8(data) {
            Ok(text) if inspect.rules.binary == BinaryMessages::Limits => controls_as_spaces(text),
            Ok(text) => Cow::Borrowed(text),
            Err(_) if inspect.rules.binary == BinaryMessages::Limits => return Ok(None),
            Err(_) => String::from_utf8_lossy(data),
        },
        _ => return Ok(None),
    };
    let verdict = if offload.runs_inline(text.len()) {
        message_verdict(waf, head, &text)
    } else {
        let (waf, head, text) = (
            Arc::clone(waf),
            crate::waf::OwnedHead::of(head),
            text.into_owned(),
        );
        offload
            .run(text.len(), move || {
                message_verdict(&waf, &head.head(), &text)
            })
            .await?
    };
    Ok(verdict.map(|verdict| {
        // (No attack rule: an engine refusal, e.g. a body limit.)
        let reason = if verdict.rules.is_empty() {
            format!("WAF refusal (status {})", verdict.status)
        } else {
            format!("WAF rules {}", verdict.rules.join(","))
        };
        (1008, reason, Some(verdict))
    }))
}

/// `text` with each control character but tab, line feed and carriage
/// return (U+0000 to U+001F, U+007F) as a space; borrowed when it has none.
fn controls_as_spaces(text: &str) -> std::borrow::Cow<'_, str> {
    let control = |b: u8| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f;
    if !text.bytes().any(control) {
        return std::borrow::Cow::Borrowed(text);
    }
    // ASCII for ASCII: the text stays UTF-8.
    let spaced: String = text
        .chars()
        .map(|c| {
            if c.is_ascii() && control(c as u8) {
                ' '
            } else {
                c
            }
        })
        .collect();
    std::borrow::Cow::Owned(spaced)
}

/// The WAF's verdict on a text message, judged as a JSON request body to the
/// upgrade URL: a JSON object or array as it is, other text as one JSON
/// string.
fn message_verdict(
    waf: &crate::waf::Waf,
    head: &RequestHead<'_>,
    text: &str,
) -> Option<crate::waf::Verdict> {
    let body = match wafi_common::json::from_str::<wafi_common::json::Value>(text) {
        Ok(wafi_common::json::Value::Object(_) | wafi_common::json::Value::Array(_)) => {
            text.to_string()
        }
        _ => wafi_common::json!({ "message": text }).to_string(),
    };
    let mut headers = head.headers.clone();
    headers.insert(header::CONTENT_LENGTH, body.len().into());
    let head = RequestHead {
        headers: &headers,
        ..*head
    };
    waf.check_body(&head, body.as_bytes())
}

/// permessage-deflate (RFC 7692) as agreed with a client on an inspected
/// connection: the client may compress its messages; the gateway never
/// compresses (RSV1 is never set on what it sends, which the extension
/// allows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Deflate {
    /// The client starts each message with an empty window: the inflater is
    /// reset after every message.
    client_no_context_takeover: bool,
}

/// The `Sec-WebSocket-Extensions` answer for the first acceptable
/// permessage-deflate offer of a client, and what it agrees to. An offer
/// with an unknown, repeated or malformed parameter is passed over, as
/// RFC 7692 section 5 asks; the server's own parameters are echoed (the
/// gateway does not compress, so any window and no context takeover suit
/// it), the client's window is left to the client (inflating with the
/// largest window reads any smaller one).
fn negotiate_deflate(headers: &HeaderMap) -> Option<(HeaderValue, Deflate)> {
    use std::fmt::Write as _;
    let window = |v: Option<&str>| {
        v.map(|v| v.trim_matches('"'))
            .filter(|v| !v.is_empty() && v.len() <= 2 && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|bits| (8..=15).contains(bits))
    };
    for value in headers.get_all(header::SEC_WEBSOCKET_EXTENSIONS) {
        let Ok(text) = value.to_str() else { continue };
        'offer: for offer in text.split(',') {
            let mut parts = offer.split(';').map(str::trim);
            if !parts
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("permessage-deflate"))
            {
                continue;
            }
            let mut seen = [false; 4];
            let (mut server_nct, mut client_nct, mut server_bits) = (false, false, None);
            for part in parts {
                let (key, value) = match part.split_once('=') {
                    Some((k, v)) => (k.trim(), Some(v.trim())),
                    None => (part, None),
                };
                let slot = match key.to_ascii_lowercase().as_str() {
                    "server_no_context_takeover" if value.is_none() => {
                        server_nct = true;
                        0
                    }
                    "client_no_context_takeover" if value.is_none() => {
                        client_nct = true;
                        1
                    }
                    "server_max_window_bits" => {
                        let Some(bits) = window(value) else {
                            continue 'offer;
                        };
                        server_bits = Some(bits);
                        2
                    }
                    "client_max_window_bits" => {
                        if value.is_some() && window(value).is_none() {
                            continue 'offer;
                        }
                        3
                    }
                    _ => continue 'offer,
                };
                if std::mem::replace(&mut seen[slot], true) {
                    continue 'offer;
                }
            }
            let mut answer = String::from("permessage-deflate");
            if server_nct {
                answer.push_str("; server_no_context_takeover");
            }
            if let Some(bits) = server_bits {
                let _ = write!(answer, "; server_max_window_bits={bits}");
            }
            if client_nct {
                answer.push_str("; client_no_context_takeover");
            }
            let value = HeaderValue::from_str(&answer).ok()?;
            return Some((
                value,
                Deflate {
                    client_no_context_takeover: client_nct,
                },
            ));
        }
    }
    None
}

/// Estimate compute-pool fairness cost for a decompression job.
///
/// A small decompression bomb (for example, 100 bytes expanding to 1 MiB
/// across stacked codings) burns CPU proportional to its decoded bound,
/// not its compressed wire length.
fn decode_offload_cost(sent: usize, limit: usize, max_ratio: usize, layers: usize) -> usize {
    let bound = crate::coding::ratio_limit(sent, limit, max_ratio).max(1);
    let floor = (64 * 1024).min(bound);
    let est = if max_ratio == 0 {
        bound
    } else {
        sent.saturating_mul(max_ratio).clamp(floor, bound)
    };
    est.saturating_mul(layers.clamp(1, crate::coding::MAX_LAYERS))
}

/// Why a compressed message could not be inflated.
#[derive(Debug, PartialEq, Eq)]
enum InflateError {
    /// Over the message limit or the decompression ratio once inflated.
    TooLarge,
    /// Not a valid DEFLATE stream.
    Corrupt,
    /// Global gateway body memory budget was exhausted mid-decompression.
    BudgetExceeded,
}

/// Inflate one permessage-deflate message (its payload plus the tail
/// `00 00 FF FF` the sender removed, RFC 7692 section 7.2.2) with the
/// connection's inflater, to at most `limit` bytes and charged against
/// `budget` (when supplied). Uses a fixed stack scratch buffer so `Vec`
/// spare capacity never lets a bomb expand past `limit` or `budget`.
fn inflate_message(
    z: &mut flate2::Decompress,
    data: &[u8],
    limit: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>), InflateError> {
    use flate2::{FlushDecompress, Status};
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(InflateError::BudgetExceeded)?),
        None => None,
    };
    let mut input = Vec::with_capacity(data.len() + 4);
    input.extend_from_slice(data);
    input.extend_from_slice(&[0, 0, 0xFF, 0xFF]);
    let mut out = Vec::new();
    let mut scratch = [0u8; 8192];
    let mut at = 0;
    loop {
        let want = limit
            .saturating_sub(out.len())
            .saturating_add(1)
            .min(scratch.len());
        let (in_before, out_before) = (z.total_in(), z.total_out());
        let status = z
            .decompress(&input[at..], &mut scratch[..want], FlushDecompress::Sync)
            .map_err(|_| InflateError::Corrupt)?;
        let consumed = (z.total_in() - in_before) as usize;
        let produced = (z.total_out() - out_before) as usize;
        at += consumed;
        if out.len().saturating_add(produced) > limit {
            return Err(InflateError::TooLarge);
        }
        if produced > 0 {
            if let Some(p) = permit.as_mut()
                && !p.try_grow(produced)
            {
                return Err(InflateError::BudgetExceeded);
            }
            out.extend_from_slice(&scratch[..produced]);
        }
        if status == Status::StreamEnd {
            // A final block (allowed by the extension): the next message
            // starts a new stream.
            z.reset(false);
            if at < input.len() && input[at..] != [0, 0, 0xFF, 0xFF] {
                return Err(InflateError::Corrupt);
            }
            return Ok((out, permit));
        }
        if produced == 0 && (consumed == 0 || at >= input.len()) {
            if at >= input.len() {
                return Ok((out, permit));
            }
            return Err(InflateError::Corrupt);
        }
    }
}

/// How the client side of a relay ended.
enum ClientSide {
    /// The client sent its close (forwarded to the upstream).
    Closed,
    /// The client's connection ended without a close.
    Gone,
    /// The client broke the protocol: it gets 1002 once what the upstream
    /// had in flight has been delivered.
    Protocol,
    /// A message was refused: upstream closed & audited; client close sent
    /// once `down` is dropped so a stalled client socket cannot deadlock.
    Refused {
        outcome: &'static str,
        code: u16,
        reason: &'static str,
    },
}

/// Relay WebSocket messages, inspecting what the client sends. Returns the
/// request log outcome.
///
/// The two directions run at once: messages from the upstream reach the
/// client while a client message is being judged or written to the
/// upstream. Written one after the other, a message larger than the socket
/// buffers, echoed by an upstream that writes while it reads, blocked both
/// sides (issue #129: 4 MiB and larger messages never came back).
async fn relay_messages<C, U>(
    app: &App,
    ctx: &RequestContext,
    request: (&wafi_http_types::Uri, &HeaderMap, Option<&ScopeKey>),
    inspect: MessageInspection,
    deflate: Option<Deflate>,
    client: C,
    upstream: U,
) -> &'static str
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use std::sync::atomic::{AtomicBool, Ordering};
    use wafi_http::ws::{Error as WsError, Limits, Message, Role, WebSocket};

    // What the upstream still sends after the other side ended (its echo of
    // earlier messages, its close) is waited for this long.
    const GRACE: Duration = Duration::from_secs(5);

    let (uri, upgrade_headers, scope) = request;
    let limited = Limits {
        max_message: inspect.rules.max_message_bytes,
        max_frame: inspect.rules.max_message_bytes,
    };
    let mut client = WebSocket::new(client, Role::Server, limited);
    if deflate.is_some() {
        client = client.accept_compressed();
    }
    let (mut client_rx, client_tx) = client.split();
    let client_tx = tokio::sync::Mutex::new(client_tx);
    let (mut upstream_rx, mut upstream_tx) =
        WebSocket::new(upstream, Role::Client, Limits::default()).split();
    let mut inflater = deflate.map(|_| flate2::Decompress::new(false));
    let client_failed = AtomicBool::new(false);
    let stop_down = AtomicBool::new(false);
    let frame_in_progress = AtomicBool::new(false);

    // Messages are judged as JSON request bodies to the upgrade URL.
    let mut headers = HeaderMap::new();
    for (name, value) in upgrade_headers {
        let n = name.as_str();
        if !HOP_BY_HOP.contains(&n) && !n.starts_with("sec-websocket-") {
            headers.append(name.clone(), value.clone());
        }
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let path_and_query = uri.path_and_query().map_or("/", |p| p.as_str()).to_string();
    let head = RequestHead {
        method: "POST",
        uri: &path_and_query,
        version: "HTTP/1.1",
        headers: &headers,
        authority: uri.authority().map(|a| a.as_str()),
        peer: SocketAddr::new(ctx.ip, 0),
        scope,
    };

    let (outcome, pending_close) = {
        // Upstream to client: everything the upstream sends, as it comes. Its
        // close is passed on, unless the client broke the protocol (that client
        // gets 1002 instead, below).
        let down = async {
            loop {
                if stop_down.load(Ordering::Acquire) {
                    return;
                }
                match upstream_rx.recv().await {
                    Some(Ok(Message::Close(frame))) => {
                        if !client_failed.load(Ordering::Acquire)
                            && !stop_down.load(Ordering::Acquire)
                        {
                            frame_in_progress.store(true, Ordering::Release);
                            let _ = client_tx.lock().await.send(Message::Close(frame)).await;
                            frame_in_progress.store(false, Ordering::Release);
                        }
                        return;
                    }
                    Some(Ok(message)) => {
                        if stop_down.load(Ordering::Acquire) {
                            return;
                        }
                        frame_in_progress.store(true, Ordering::Release);
                        let res = client_tx.lock().await.send(message).await;
                        frame_in_progress.store(false, Ordering::Release);
                        if res.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
            }
        };

        // Client to upstream: each message judged, then passed on.
        let up = async {
            // Refuse the connection: close upstream and record audit/strikes
            // immediately (never waiting on a client that may have stopped
            // reading), then deliver the client close frame once `down` drops.
            macro_rules! refuse {
                ($code:expr, $reason:expr, $audit:expr, $strike:expr, $outcome:expr) => {{
                    tracing::warn!(ip = %ctx.ip, site = ?ctx.site, reason = %$audit, code = $code, "WebSocket connection closed by policy");
                    stop_down.store(true, Ordering::Release);
                    let _ = timeout(GRACE, upstream_tx.close(None)).await;
                    audit_message(app, ctx, uri, upgrade_headers, $audit, $strike).await;
                    return ClientSide::Refused {
                        outcome: $outcome,
                        code: $code,
                        reason: $reason,
                    };
                }};
            }
            let per_minute = inspect.rules.max_messages_per_minute;
            let mut window = Instant::now();
            let mut count = 0u32;
            loop {
                let message = match client_rx.recv().await {
                    Some(Ok(message)) => message,
                    Some(Err(WsError::Capacity)) => refuse!(
                        1009,
                        "message too big",
                        "message exceeds max_message_bytes",
                        false,
                        "closed:message_too_big"
                    ),
                    Some(Err(WsError::Protocol(what))) => {
                        tracing::debug!(ip = %ctx.ip, site = ?ctx.site, what, "WebSocket client broke the protocol");
                        client_failed.store(true, Ordering::Release);
                        let _ = timeout(GRACE, upstream_tx.close(None)).await;
                        return ClientSide::Protocol;
                    }
                    _ => {
                        let _ = timeout(GRACE, upstream_tx.close(None)).await;
                        return ClientSide::Gone;
                    }
                };
                let (message, _inflated_permit) = match message {
                    Message::Close(frame) => {
                        let _ = timeout(GRACE, upstream_tx.close(frame)).await;
                        return ClientSide::Closed;
                    }
                    Message::Compressed { text, data } => {
                        let Some(z) = inflater.take() else {
                            unreachable!("compressed messages are accepted only with an inflater")
                        };
                        let ratio = app.config.edge.max_decompression_ratio;
                        let limit = crate::coding::ratio_limit(
                            data.len(),
                            inspect.rules.max_message_bytes,
                            ratio,
                        );
                        let reset = deflate.is_some_and(|d| d.client_no_context_takeover);
                        let cost = decode_offload_cost(
                            data.len(),
                            inspect.rules.max_message_bytes,
                            ratio,
                            1,
                        );
                        let below = usize::from(app.config.edge.waf_offload_bytes > 0);
                        let budget = app.body_budget.clone();
                        let decode = crate::compute::Offload::new(
                            &app.compute.decode,
                            below,
                            app.compute.client_key(ctx.ip),
                        );
                        let ran = decode
                            .run(cost, move || {
                                let mut z = z;
                                let out = inflate_message(&mut z, &data, limit, Some(&budget));
                                if reset {
                                    z.reset(false);
                                }
                                (z, out)
                            })
                            .await;
                        let Ok((z, inflated)) = ran else {
                            // The inflater went with the refused job: the
                            // connection cannot go on in either mode.
                            refuse!(
                                1013,
                                "try again later",
                                "WAF threads busy",
                                false,
                                "closed:waf_busy"
                            )
                        };
                        inflater = Some(z);
                        match inflated {
                            Err(InflateError::TooLarge) => refuse!(
                                1009,
                                "message too big",
                                "compressed message exceeds max_message_bytes or the decompression ratio",
                                false,
                                "closed:message_too_big"
                            ),
                            Err(InflateError::Corrupt) => refuse!(
                                1007,
                                "invalid compressed data",
                                "compressed message is not valid DEFLATE",
                                false,
                                "closed:protocol_error"
                            ),
                            Err(InflateError::BudgetExceeded) => refuse!(
                                1013,
                                "try again later",
                                "gateway memory budget exceeded",
                                false,
                                "closed:memory_budget"
                            ),
                            Ok((bytes, permit)) if text => match String::from_utf8(bytes) {
                                Ok(text) => (Message::Text(text), permit),
                                Err(_) => refuse!(
                                    1007,
                                    "invalid UTF-8",
                                    "compressed text message is not UTF-8",
                                    false,
                                    "closed:protocol_error"
                                ),
                            },
                            Ok((bytes, permit)) => (Message::Binary(Bytes::from(bytes)), permit),
                        }
                    }
                    other => (other, None),
                };
                if per_minute > 0 && matches!(message, Message::Text(_) | Message::Binary(_)) {
                    if window.elapsed() >= Duration::from_secs(60) {
                        window = Instant::now();
                        count = 0;
                    }
                    count += 1;
                    if count > per_minute {
                        refuse!(
                            1008,
                            "too many messages",
                            "message rate exceeded",
                            false,
                            "closed:message_rate"
                        );
                    }
                }
                let judged =
                    message_violation(&inspect, &head, &message, &waf_offload(app, ctx.ip)).await;
                let Ok(violation) = judged else {
                    // The WAF's threads were busy: block mode refuses the
                    // message (try again later), detect mode lets it pass.
                    if waf_busy(app, inspect.mode).is_some() {
                        refuse!(
                            1013,
                            "try again later",
                            "WAF threads busy",
                            false,
                            "closed:waf_busy"
                        );
                    }
                    if upstream_tx.send(message).await.is_err() {
                        return ClientSide::Gone;
                    }
                    continue;
                };
                if let Some((code, reason, verdict)) = violation {
                    // A verdict of capabilities in `detect` only is
                    // recorded, never refused.
                    let mode = match &verdict {
                        Some(v) if v.detect_only => inspect.mode.min(Mode::Detect),
                        _ => inspect.mode,
                    };
                    let blocking = verdict.is_none() || mode == Mode::Block;
                    if let Some(verdict) = &verdict {
                        app.metrics.waf.with_label_values(&[mode.as_str()]).inc();
                        for rule in &verdict.rules {
                            app.metrics
                                .waf_rules
                                .with_label_values(&[rule.as_str()])
                                .inc();
                        }
                    }
                    if blocking {
                        refuse!(
                            code,
                            "policy violation",
                            &reason,
                            verdict.is_some(),
                            "closed:policy_violation"
                        );
                    }
                    tracing::warn!(ip = %ctx.ip, site = ?ctx.site, %reason, "WebSocket message would be refused (detect mode)");
                    audit_message(app, ctx, uri, upgrade_headers, &reason, false).await;
                }
                if upstream_tx.send(message).await.is_err() {
                    return ClientSide::Gone;
                }
            }
        };

        tokio::pin!(up, down);
        tokio::select! {
            ended = &mut up => match ended {
                ClientSide::Refused { outcome, code, reason } => {
                    // If `down` was mid-write to a healthy client, wait briefly
                    // for that frame to finish so the close frame is valid; if
                    // the client stopped reading, exit without deadlocking.
                    let clean = !frame_in_progress.load(Ordering::Acquire)
                        || timeout(Duration::from_millis(200), &mut down).await.is_ok();
                    (outcome, clean.then_some((code, reason)))
                }
                ClientSide::Protocol => {
                    // What the upstream had in flight (its echo of earlier
                    // messages) reaches the client first, then 1002.
                    let drained = timeout(GRACE, &mut down).await.is_ok();
                    let clean = drained || !frame_in_progress.load(Ordering::Acquire);
                    ("closed:protocol_error", clean.then_some((1002, "protocol error")))
                }
                ClientSide::Closed | ClientSide::Gone => {
                    // The upstream answers the close (and finishes what it was
                    // sending) before the client is let go.
                    let _ = timeout(GRACE, &mut down).await;
                    ("completed", None)
                }
            },
            () = &mut down => {
                // The upstream closed (its close passed on): the client's answer
                // is forwarded before both are let go.
                match timeout(GRACE, &mut up).await {
                    Ok(ClientSide::Refused { outcome, code, reason }) => {
                        (outcome, Some((code, reason)))
                    }
                    Ok(ClientSide::Protocol) => ("closed:protocol_error", Some((1002, "protocol error"))),
                    _ => ("completed", None),
                }
            }
        }
    };
    // `up` and `down` have been dropped (releasing any mutex lock held by a
    // cancelled `down`), so acquiring `client_tx` here can never deadlock.
    if let Some((code, reason)) = pending_close {
        let mut client_tx = client_tx.into_inner();
        let _ = timeout(
            GRACE,
            client_tx.close(Some((code, reason.chars().take(100).collect()))),
        )
        .await;
    }
    outcome
}

async fn audit_message(
    app: &App,
    ctx: &RequestContext,
    uri: &wafi_http_types::Uri,
    headers: &HeaderMap,
    reason: &str,
    strike: bool,
) {
    let event = SecurityEvent::new(ctx, "GET", uri, headers, "block", "websocket", 0);
    app.security
        .refused(event.detail(reason), ctx.ip, strike)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message_inspection() -> MessageInspection {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let waf = crate::waf::Waf::load(
            &crate::waf::WafConfig {
                crs: Some(root.join("third_party/coreruleset")),
                semantic: false,
                before_crs: Vec::new(),
                rules: vec![],
            },
            1 << 20,
            "",
        )
        .unwrap();
        MessageInspection {
            rules: crate::security::policy::WebSocketInspection {
                waf: true,
                max_message_bytes: 16 << 20,
                max_messages_per_minute: 0,
                allow_binary: true,
                binary: crate::security::policy::BinaryMessages::Waf,
                compression: true,
            },
            waf: Some(Arc::new(waf)),
            mode: Mode::Block,
        }
    }

    fn message_head(headers: &HeaderMap) -> RequestHead<'_> {
        RequestHead {
            method: "POST",
            uri: "/ws",
            version: "HTTP/1.1",
            headers,
            authority: None,
            peer: "203.0.113.7:0".parse().unwrap(),
            scope: None,
        }
    }

    /// Offload on the compute pool from `below` bytes.
    fn test_offload(below: usize) -> crate::compute::Offload {
        // A pool of its own for every call (two threads, kept for the
        // process): the process's pool is shared by every test running at
        // once, and while other keys hold work there, a job costing more than
        // the key floor (1 MiB; a long message) is throttled
        // (Busy(Throttled)), whatever its key.
        let edge = crate::config::Edge {
            compute_threads: 2,
            ..crate::config::Edge::default()
        };
        let compute: &'static crate::compute::Compute =
            Box::leak(Box::new(crate::compute::Compute::new(&edge)));
        crate::compute::Offload::new(&compute.waf, below, 1)
    }

    fn message_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "ws.example".parse().unwrap());
        h.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        h.insert(header::USER_AGENT, "Mozilla/5.0".parse().unwrap());
        h.insert(header::ACCEPT, "*/*".parse().unwrap());
        h
    }

    /// A body check runs inline under the threshold, on another thread at or
    /// over it, and always inline with a threshold of 0.
    #[tokio::test(flavor = "current_thread")]
    async fn body_checks_run_off_the_core_when_long() {
        let here = std::thread::current().id();
        let compute = crate::compute::Compute::global(&crate::config::Edge::default());
        let ran = |offload, len| {
            let offload = crate::compute::Offload::new(&compute.check, offload, 0);
            async move { offload.run(len, || std::thread::current().id()).await }
        };
        assert_eq!(ran(16 << 10, 100).await.unwrap(), here);
        assert_ne!(ran(16 << 10, 16 << 10).await.unwrap(), here);
        assert_eq!(ran(0, 1 << 30).await.unwrap(), here);
    }

    /// A long WebSocket message is judged on the WAF's threads, with the
    /// same verdict as inline.
    #[tokio::test(flavor = "current_thread")]
    async fn websocket_messages_judged_on_the_waf_threads_as_inline() {
        use wafi_http::ws::Message;
        let inspect = message_inspection();
        let headers = message_headers();
        let head = message_head(&headers);
        let pad = "p".repeat(32 << 10);
        for text in [
            format!(r#"{{"q":"hello","pad":"{pad}"}}"#),
            format!(r#"{{"q":"1' UNION SELECT password FROM users--","pad":"{pad}"}}"#),
            format!("plain <script>alert(1)</script> {pad}"),
        ] {
            let message = Message::Text(text);
            let inline = message_violation(
                &inspect,
                &head,
                &message,
                &crate::compute::Offload::inline(),
            )
            .await
            .unwrap();
            let offloaded = message_violation(&inspect, &head, &message, &test_offload(1))
                .await
                .unwrap();
            assert_eq!(
                inline
                    .as_ref()
                    .map(|(code, reason, _)| (*code, reason.clone())),
                offloaded
                    .as_ref()
                    .map(|(code, reason, _)| (*code, reason.clone()))
            );
        }
        // The attack is refused either way.
        let attack = Message::Text(format!(
            r#"{{"q":"1' UNION SELECT password FROM users--","pad":"{pad}"}}"#
        ));
        assert!(
            message_violation(&inspect, &head, &attack, &test_offload(1))
                .await
                .unwrap()
                .is_some()
        );
    }

    /// Bytes from xorshift64, as random binary payloads.
    pub(super) fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// `binary = "waf"` (the default) judges every binary message, invalid
    /// UTF-8 read as U+FFFD; `"limits"` judges only the binary messages that
    /// are valid UTF-8, so flipping the opcode does not get text past the
    /// rules. Random bytes that CRS refuses pass under "limits".
    #[tokio::test(flavor = "current_thread")]
    async fn binary_messages_are_judged_as_the_site_chooses() {
        use crate::security::policy::BinaryMessages;
        use wafi_http::ws::Message;
        let headers = message_headers();
        let head = message_head(&headers);
        let binary = |data: &[u8]| Message::Binary(Bytes::copy_from_slice(data));
        let attack = b"plain <script>alert(1)</script>".to_vec();
        let mut hidden = b"\xff\xfe".to_vec();
        hidden.extend_from_slice(&attack);
        // Random bytes: CRS refuses them as SQL injection (942100) and as a
        // NUL byte (920270).
        let random = [random_bytes(22, 64), random_bytes(2, 64)];
        assert!(
            random
                .iter()
                .chain([&hidden])
                .all(|data| std::str::from_utf8(data).is_err())
        );
        for (binary_mode, refused) in [
            (BinaryMessages::Waf, [true, true, true, true, false]),
            (BinaryMessages::Limits, [false, false, true, false, false]),
        ] {
            let mut inspect = message_inspection();
            inspect.rules.binary = binary_mode;
            let messages = [
                binary(&random[0]),
                binary(&random[1]),
                // Text sent as binary.
                binary(&attack),
                // Not UTF-8: judged only under "waf".
                binary(&hidden),
                binary(b"hello"),
            ];
            for (message, refused) in messages.iter().zip(refused) {
                for offload in [crate::compute::Offload::inline(), test_offload(1)] {
                    let verdict = message_violation(&inspect, &head, message, &offload)
                        .await
                        .unwrap();
                    assert_eq!(
                        verdict.is_some(),
                        refused,
                        "{binary_mode:?} {message:?}: {verdict:?}"
                    );
                    if let Some((code, _, waf)) = verdict {
                        assert_eq!(code, 1008);
                        assert!(waf.is_some());
                    }
                }
            }
            // Refusing binary messages still comes first.
            inspect.rules.allow_binary = false;
            let refused = message_violation(
                &inspect,
                &head,
                &binary(b"hello"),
                &crate::compute::Offload::inline(),
            )
            .await
            .unwrap();
            assert_eq!(refused.map(|(code, _, _)| code), Some(1003));
        }
    }

    /// Under `binary = "limits"`, a binary message that is valid UTF-8 is
    /// judged for attack text, not for the control bytes binary protocols
    /// carry: the first 16 bytes of a bitmap (Autobahn case 12.2.1: ASCII
    /// with NULs, refused by 920270 as an invalid character) pass, attack
    /// text with NULs around it is still refused. `"waf"` and text messages
    /// keep the NUL check, as a JSON request body does (920270 on ARGS).
    #[tokio::test(flavor = "current_thread")]
    async fn limits_reads_control_bytes_of_binary_messages_as_spaces() {
        use crate::security::policy::BinaryMessages;
        use wafi_http::ws::Message;
        let headers = message_headers();
        let head = message_head(&headers);
        let binary = |data: &[u8]| Message::Binary(Bytes::copy_from_slice(data));
        let bitmap = b"BM6\x04\x04\0\0\0\0\x006\x04\0\0(\0";
        let attack = b"\0\x01plain <script>alert(1)</script>\0\x7f";
        // A small protobuf (field 1 = 5, field 2 = "testing", field 3 empty):
        // ASCII, so valid UTF-8.
        let protobuf = b"\x08\x05\x12\x07testing\x1a\x00";
        assert!(
            [&bitmap[..], &attack[..], &protobuf[..]]
                .iter()
                .all(|data| std::str::from_utf8(data).is_ok())
        );
        let judge = |binary_mode, message: Message| {
            let mut inspect = message_inspection();
            inspect.rules.binary = binary_mode;
            let head = &head;
            async move {
                message_violation(&inspect, head, &message, &crate::compute::Offload::inline())
                    .await
                    .unwrap()
                    .map(|(_, reason, _)| reason)
            }
        };
        assert_eq!(judge(BinaryMessages::Limits, binary(bitmap)).await, None);
        assert_eq!(judge(BinaryMessages::Limits, binary(protobuf)).await, None);
        let refused = judge(BinaryMessages::Limits, binary(attack)).await;
        assert!(
            refused.as_ref().is_some_and(|r| !r.contains("920270")),
            "{refused:?}"
        );
        let nul = judge(BinaryMessages::Waf, binary(bitmap)).await;
        assert!(
            nul.as_ref().is_some_and(|r| r.contains("920270")),
            "{nul:?}"
        );
        let text = Message::Text(String::from_utf8(bitmap.to_vec()).unwrap());
        let nul = judge(BinaryMessages::Limits, text).await;
        assert!(
            nul.as_ref().is_some_and(|r| r.contains("920270")),
            "{nul:?}"
        );
        assert_eq!(controls_as_spaces("a\tb\nc"), "a\tb\nc");
        assert!(matches!(
            controls_as_spaces("plain é"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(controls_as_spaces("\0é\x1f\x7f\r"), " é  \r");
    }

    /// While a long message is judged, the core goes on serving its other
    /// connections: a task ticking on the same single-threaded runtime keeps
    /// running. Inline, it waited for the whole inspection.
    #[tokio::test(flavor = "current_thread")]
    async fn a_long_websocket_message_does_not_hold_up_the_core() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wafi_http::ws::Message;
        let inspect = message_inspection();
        let headers = message_headers();
        let head = message_head(&headers);
        let words = "alpha order delivery customer note please call before the weekend ";
        let message = Message::Text(format!(r#"{{"q":"{}"}}"#, words.repeat(60_000)));
        let ticks = Arc::new(AtomicUsize::new(0));
        // A tick each time the runtime gets to it, not each millisecond: how
        // long the inspection takes depends on the machine (under 5 ms on a
        // fast one), whether the core is free while it runs does not.
        let ticker = {
            let ticks = Arc::clone(&ticks);
            tokio::spawn(async move {
                loop {
                    tokio::task::yield_now().await;
                    ticks.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        tokio::task::yield_now().await;
        // Inline (0: no offload) the ticker cannot run until it is over.
        let started = std::time::Instant::now();
        let before = ticks.load(Ordering::Relaxed);
        message_violation(
            &inspect,
            &head,
            &message,
            &crate::compute::Offload::inline(),
        )
        .await
        .unwrap();
        let inline_time = started.elapsed();
        let inline_ticks = ticks.load(Ordering::Relaxed) - before;
        assert_eq!(inline_ticks, 0, "inline took {inline_time:?}");
        // On the WAF's threads it runs meanwhile.
        let started = std::time::Instant::now();
        let before = ticks.load(Ordering::Relaxed);
        message_violation(&inspect, &head, &message, &test_offload(16 << 10))
            .await
            .unwrap();
        let elapsed = started.elapsed();
        let during = ticks.load(Ordering::Relaxed) - before;
        ticker.abort();
        assert!(
            during >= 2,
            "the core was held: {during} ticks in {elapsed:?}"
        );
    }

    #[test]
    fn connection_lists_matches_case_insensitively() {
        let mut h = HeaderMap::new();
        assert!(!connection_lists(&h, "x-foo"));
        h.append(header::CONNECTION, "keep-alive, X-Foo".parse().unwrap());
        h.append(header::CONNECTION, " , X-Bar ".parse().unwrap());
        assert!(connection_lists(&h, "keep-alive"));
        assert!(connection_lists(&h, "x-foo"));
        assert!(connection_lists(&h, "x-bar"));
        assert!(!connection_lists(&h, "x-baz"));
    }

    #[test]
    fn fast_header_classifiers_match_canonical_lists() {
        for &h in HOP_BY_HOP {
            assert!(is_hop_by_hop(h), "missing hop-by-hop: {h}");
        }
        for &h in FORWARDING {
            assert!(is_forwarding(h), "missing forwarding: {h}");
        }
        for normal in [
            "host",
            "user-agent",
            "accept",
            "content-type",
            "content-length",
            "cookie",
            "authorization",
            "x-request-id",
            "cache-control",
        ] {
            assert!(
                !is_hop_by_hop(normal),
                "false positive hop-by-hop: {normal}"
            );
            assert!(
                !is_forwarding(normal),
                "false positive forwarding: {normal}"
            );
        }
    }

    #[test]
    fn in_place_upstream_headers_matches_builder() {
        fn canonical_entries(h: &HeaderMap) -> Vec<(String, Vec<Vec<u8>>)> {
            let mut out: Vec<(String, Vec<Vec<u8>>)> = h
                .keys()
                .map(|k| {
                    let vals = h.get_all(k).iter().map(|v| v.as_bytes().to_vec()).collect();
                    (k.as_str().to_string(), vals)
                })
                .collect();
            out.sort_by(|a, b| a.0.cmp(&b.0));
            out
        }

        let peer: SocketAddr = "127.0.0.1:43210".parse().unwrap();
        let peer_ip = HeaderValue::from_static("127.0.0.1");
        let site_host = HeaderValue::from_static("example.com");

        struct Case<'a> {
            name: &'a str,
            tls: bool,
            client: IpAddr,
            host: &'a str,
            pairs: &'a [(&'a str, &'a str)],
        }
        let cases = [
            Case {
                name: "normal_get",
                tls: false,
                client: peer.ip(),
                host: "example.com",
                pairs: &[
                    ("host", "example.com:8080"),
                    ("user-agent", "wrk"),
                    ("connection", "keep-alive"),
                    ("accept", "*/*"),
                ],
            },
            Case {
                name: "host_mismatch_and_spoofed_forwarding",
                tls: true,
                client: peer.ip(),
                host: "example.com",
                pairs: &[
                    ("host", "evil.example"),
                    ("x-forwarded-for", "1.2.3.4"),
                    ("x-real-ip", "5.6.7.8"),
                    ("forwarded", "for=9.9.9.9"),
                    ("client-cert", "fake"),
                    ("x-original-url", "/admin"),
                    ("x-custom", "keep-me"),
                ],
            },
            Case {
                name: "connection_nominated_extras",
                tls: false,
                client: peer.ip(),
                host: "example.com",
                pairs: &[
                    ("host", "example.com"),
                    ("connection", "keep-alive, x-secret-hop"),
                    ("x-secret-hop", "must-strip"),
                    ("x-keep", "ok"),
                ],
            },
            Case {
                name: "trusted_proxy_overridden_client_ip",
                tls: true,
                client: "203.0.113.9".parse().unwrap(),
                host: "other.example",
                pairs: &[("accept", "application/json")],
            },
        ];

        for case in &cases {
            let mut incoming = HeaderMap::new();
            for &(k, v) in case.pairs {
                incoming.append(
                    HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            }
            let expected =
                upstream_headers_with(case.tls, &incoming, case.client, case.host, false);
            let mut actual = incoming.clone();
            prepare_upstream_headers_in_place_with(
                case.tls,
                Some(&site_host),
                &mut actual,
                case.client,
                peer,
                Some(&peer_ip),
                case.host,
            );
            assert_eq!(
                canonical_entries(&actual),
                canonical_entries(&expected),
                "mismatch in case {}",
                case.name
            );
        }
    }

    #[test]
    fn connection_header_cannot_strip_injected_or_protected_headers() {
        let peer: SocketAddr = "198.51.100.7:54321".parse().unwrap();
        let peer_ip = HeaderValue::from_str(&peer.ip().to_string()).unwrap();
        let site_host = HeaderValue::from_static("example.com");

        // 1. Client sends Connection naming identity header + Content-Type + hop header.
        let mut req_headers = HeaderMap::new();
        req_headers.insert(header::HOST, HeaderValue::from_static("example.com"));
        req_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        req_headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("X-Auth-User, Content-Type, X-Client-Hop"),
        );
        req_headers.insert(
            HeaderName::from_static("x-client-hop"),
            HeaderValue::from_static("drop-me"),
        );
        req_headers.insert(
            HeaderName::from_static("x-auth-user"),
            HeaderValue::from_static("spoofed"),
        );

        // Ingress strips client-nominated hop headers BEFORE forward_auth / WASM runs.
        strip_client_connection_headers(&mut req_headers);
        assert!(req_headers.get("x-client-hop").is_none());
        assert!(req_headers.get("x-auth-user").is_none());
        assert!(req_headers.get(header::CONNECTION).is_none());
        assert_eq!(
            req_headers.get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );

        // Trusted forward_auth injects X-Auth-User after ingress stripping.
        req_headers.insert(
            HeaderName::from_static("x-auth-user"),
            HeaderValue::from_static("alice"),
        );
        let out = upstream_headers_with(true, &req_headers, peer.ip(), "example.com", false);
        assert_eq!(out.get("x-auth-user").unwrap(), "alice");
        assert_eq!(out.get(header::CONTENT_TYPE).unwrap(), "application/json");

        let mut in_place = req_headers.clone();
        prepare_upstream_headers_in_place_with(
            true,
            Some(&site_host),
            &mut in_place,
            peer.ip(),
            peer,
            Some(&peer_ip),
            "example.com",
        );
        assert_eq!(in_place.get("x-auth-user").unwrap(), "alice");
        assert_eq!(
            in_place.get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );

        // 2. Direct upstream_headers_with also refuses to strip protected headers via Connection.
        let mut direct = HeaderMap::new();
        direct.insert(header::HOST, HeaderValue::from_static("example.com"));
        direct.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        direct.insert(header::CONTENT_LENGTH, HeaderValue::from_static("42"));
        direct.insert(
            header::CONNECTION,
            HeaderValue::from_static("Content-Type, Content-Length, Host"),
        );
        let direct_out = upstream_headers_with(true, &direct, peer.ip(), "example.com", false);
        assert_eq!(
            direct_out.get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(direct_out.get(header::CONTENT_LENGTH).unwrap(), "42");
        assert_eq!(direct_out.get(header::HOST).unwrap(), "example.com");

        // 3. WebSocket Upgrade token is preserved when client combines Upgrade with extra Connection tokens.
        let mut ws_headers = HeaderMap::new();
        ws_headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        ws_headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("Upgrade, X-Auth-User"),
        );
        strip_client_connection_headers(&mut ws_headers);
        assert!(has_connection_upgrade(&ws_headers));
        assert_eq!(ws_headers.get(header::UPGRADE).unwrap(), "websocket");
        assert!(!has_connection_extras(&ws_headers));

        // 4. Pass 3 Alert 4: `Connection: X-WaFi-Principal, X-WaFi-Principal-Name`
        // cannot strip authenticated identity headers even if called directly.
        let mut principal_headers = HeaderMap::new();
        principal_headers.insert(header::HOST, HeaderValue::from_static("example.com"));
        principal_headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("X-WaFi-Principal, X-WaFi-Principal-Name"),
        );
        principal_headers.insert(
            HeaderName::from_static("x-wafi-principal"),
            HeaderValue::from_static("user-123"),
        );
        principal_headers.insert(
            HeaderName::from_static("x-wafi-principal-name"),
            HeaderValue::from_static("Alice"),
        );
        let principal_out =
            upstream_headers_with(true, &principal_headers, peer.ip(), "example.com", false);
        assert_eq!(principal_out.get("x-wafi-principal").unwrap(), "user-123");
        assert_eq!(principal_out.get("x-wafi-principal-name").unwrap(), "Alice");

        let mut principal_in_place = principal_headers.clone();
        prepare_upstream_headers_in_place_with(
            true,
            Some(&site_host),
            &mut principal_in_place,
            peer.ip(),
            peer,
            Some(&peer_ip),
            "example.com",
        );
        assert_eq!(
            principal_in_place.get("x-wafi-principal").unwrap(),
            "user-123"
        );
        assert_eq!(
            principal_in_place.get("x-wafi-principal-name").unwrap(),
            "Alice"
        );

        // 5. Pass 4 Alert 7: client-supplied `:port` suffix in Host is stripped
        // so upstream `Host`, `X-Forwarded-Host`, and response cache keys match.
        let mut port_headers = HeaderMap::new();
        port_headers.insert(header::HOST, HeaderValue::from_static("example.com:1337"));
        let port_out = upstream_headers_with(true, &port_headers, peer.ip(), "example.com", false);
        assert_eq!(port_out.get(header::HOST).unwrap(), "example.com");
        assert_eq!(port_out.get("x-forwarded-host").unwrap(), "example.com");

        let mut port_in_place = port_headers;
        prepare_upstream_headers_in_place_with(
            true,
            Some(&site_host),
            &mut port_in_place,
            peer.ip(),
            peer,
            Some(&peer_ip),
            "example.com",
        );
        assert_eq!(port_in_place.get(header::HOST).unwrap(), "example.com");
        assert_eq!(
            port_in_place.get("x-forwarded-host").unwrap(),
            "example.com"
        );
    }
}

#[cfg(test)]
mod ws_relay_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wafi_http::ws::{Limits, Message, Role, WebSocket};

    fn inspection(compression: bool) -> MessageInspection {
        MessageInspection {
            rules: crate::security::policy::WebSocketInspection {
                waf: false,
                max_message_bytes: 16 << 20,
                max_messages_per_minute: 0,
                allow_binary: true,
                binary: crate::security::policy::BinaryMessages::Waf,
                compression,
            },
            waf: None,
            mode: Mode::Block,
        }
    }

    /// A relay over in-memory pipes with small buffers: the client's end,
    /// the upstream's end, and the relay's outcome.
    fn relay(
        deflate: Option<Deflate>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<&'static str>,
    ) {
        // Inspection and inflation inline: these tests are about the relay's
        // bounds and framing. The compute pool is the process's, shared by
        // every test, and refuses a large job while other tests hold it past
        // its bounds (1013), which is right under load but not what these
        // check. Offloading is tested in `tests`
        // (websocket_messages_judged_on_the_waf_threads_as_inline).
        let mut config = crate::config::Config::default();
        config.edge.waf_offload_bytes = 0;
        relay_with(config, inspection(deflate.is_some()), deflate)
    }

    /// As `relay`, with the gateway's configuration and the inspection as
    /// given.
    fn relay_with(
        config: crate::config::Config,
        inspect: MessageInspection,
        deflate: Option<Deflate>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<&'static str>,
    ) {
        let app = App::new(config, "admin".into()).unwrap();
        let (client_end, relay_client) = tokio::io::duplex(64 * 1024);
        let (relay_upstream, upstream_end) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = RequestContext::default();
            let uri: wafi_http_types::Uri = "/ws".parse().unwrap();
            // A browser's upgrade: the WAF judges messages with its headers.
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, "ws.example".parse().unwrap());
            headers.insert(header::USER_AGENT, "Mozilla/5.0".parse().unwrap());
            headers.insert(header::ACCEPT, "*/*".parse().unwrap());
            relay_messages(
                &app,
                &ctx,
                (&uri, &headers, None),
                inspect,
                deflate,
                relay_client,
                relay_upstream,
            )
            .await
        });
        (client_end, upstream_end, task)
    }

    /// A masked client frame, with RSV1 when `rsv1`.
    fn client_frame(opcode: u8, rsv1: bool, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x80 | if rsv1 { 0x40 } else { 0 } | opcode];
        match payload.len() {
            n @ 0..=125 => out.push(0x80 | n as u8),
            n @ 126..=0xFFFF => {
                out.push(0x80 | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(0x80 | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        let mask = [1u8, 2, 3, 4];
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        out
    }

    /// permessage-deflate as a client sends it: raw DEFLATE, sync-flushed,
    /// without the trailing 00 00 FF FF.
    fn deflate_message(z: &mut flate2::Compress, data: &[u8]) -> Vec<u8> {
        let start = z.total_in();
        let mut out = Vec::with_capacity(data.len() / 2 + 64);
        loop {
            out.reserve(64 * 1024);
            let done = (z.total_in() - start) as usize;
            z.compress_vec(&data[done..], &mut out, flate2::FlushCompress::Sync)
                .unwrap();
            // Done when all input is in and the flush did not fill the room.
            if (z.total_in() - start) as usize == data.len() && out.len() < out.capacity() {
                break;
            }
        }
        assert!(out.ends_with(&[0, 0, 0xFF, 0xFF]));
        out.truncate(out.len() - 4);
        out
    }

    /// 4 MiB messages in both directions at once, the upstream writing while
    /// the client writes. Relayed one direction at a time, both sides blocked
    /// once the buffers were full (issue #129).
    #[tokio::test]
    async fn large_messages_flow_both_ways_at_once() {
        let (client_end, upstream_end, task) = relay(None);
        let lim = Limits {
            max_message: 16 << 20,
            max_frame: 16 << 20,
        };
        let size = 4 << 20;
        let upstream = tokio::spawn(async move {
            let (mut rx, mut tx) = WebSocket::new(upstream_end, Role::Server, lim).split();
            let send = tokio::spawn(async move {
                tx.send(Message::Binary(Bytes::from(vec![9u8; size])))
                    .await
                    .unwrap();
                tx
            });
            let got = rx.recv().await.unwrap().unwrap();
            let mut tx = send.await.unwrap();
            tx.send(got).await.unwrap();
            rx.recv().await
        });
        let (mut rx, mut tx) = WebSocket::new(client_end, Role::Client, lim).split();
        let send = tokio::spawn(async move {
            tx.send(Message::Text("x".repeat(size))).await.unwrap();
            tx
        });
        let first = tokio::time::timeout(Duration::from_secs(20), rx.recv())
            .await
            .expect("the upstream's message came through")
            .unwrap()
            .unwrap();
        assert!(matches!(first, Message::Binary(ref d) if d.len() == size));
        let echo = tokio::time::timeout(Duration::from_secs(20), rx.recv())
            .await
            .expect("the echo came back")
            .unwrap()
            .unwrap();
        assert!(matches!(echo, Message::Text(ref t) if t.len() == size));
        let mut tx = send.await.unwrap();
        tx.close(None).await.unwrap();
        drop(upstream);
        let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
    }

    /// A client that breaks the protocol gets what the upstream was sending
    /// back first, then 1002 (Autobahn's strict behaviour).
    #[tokio::test]
    async fn a_protocol_error_closes_after_the_echo() {
        let (mut client_end, upstream_end, task) = relay(None);
        tokio::spawn(async move {
            let mut ws = WebSocket::new(upstream_end, Role::Server, Limits::default());
            while let Some(Ok(m)) = ws.recv().await {
                if matches!(m, Message::Close(_)) {
                    let _ = ws.close(None).await;
                    break;
                }
                // A slow echo: the bad frame is already in.
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = ws.send(m).await;
            }
        });
        let mut bytes = client_frame(1, false, b"hello");
        bytes.extend(client_frame(3, false, b"bad opcode"));
        client_end.write_all(&bytes).await.unwrap();
        let mut ws = WebSocket::new(client_end, Role::Client, Limits::default());
        assert_eq!(
            ws.recv().await.unwrap().unwrap(),
            Message::Text("hello".into())
        );
        assert_eq!(
            ws.recv().await.unwrap().unwrap(),
            Message::Close(Some((1002, "protocol error".into())))
        );
        assert_eq!(task.await.unwrap(), "closed:protocol_error");
    }

    /// permessage-deflate: compressed messages reach the upstream inflated,
    /// with the window kept from one message to the next; a bomb past the
    /// limit is refused with 1009.
    /// Autobahn 12.1.2: a thousand small compressed messages in a row, on
    /// one deflate context, each echoed by the upstream, with the gateway's
    /// default offload (the inflation of each goes to the compute pool).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn many_compressed_messages_are_all_echoed() {
        // As the evaluation's wafi-wsi: the WAF (CRS) judges every message.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let waf = crate::waf::Waf::load(
            &crate::waf::WafConfig {
                crs: Some(root.join("third_party/coreruleset")),
                semantic: false,
                before_crs: Vec::new(),
                rules: vec![],
            },
            1 << 20,
            "",
        )
        .unwrap();
        let mut inspect = inspection(true);
        inspect.rules.waf = true;
        inspect.waf = Some(Arc::new(waf));
        let (client_end, upstream_end, task) = relay_with(
            crate::config::Config::default(),
            inspect,
            Some(Deflate {
                client_no_context_takeover: false,
            }),
        );
        tokio::spawn(async move {
            let (mut rx, mut tx) =
                WebSocket::new(upstream_end, Role::Server, Limits::default()).split();
            while let Some(Ok(m)) = rx.recv().await {
                if tx.send(m).await.is_err() {
                    break;
                }
            }
        });
        let count = 1000;
        let mut z = flate2::Compress::new(flate2::Compression::default(), false);
        let mut bytes = Vec::new();
        for i in 0..count {
            // Letters, sent as binary: judged as text under either
            // `binary` (random bytes would be refused under "waf").
            let payload: Vec<u8> = (0..64u32)
                .map(|j| b'a' + ((i * 7 + j * 13) % 26) as u8)
                .collect();
            bytes.extend(client_frame(2, true, &deflate_message(&mut z, &payload)));
        }
        let (mut read, mut write) = tokio::io::split(client_end);
        let writer = tokio::spawn(async move {
            write.write_all(&bytes).await.unwrap();
            write
        });
        // Count the data frames that come back (server frames: unmasked).
        let mut got = 0;
        let mut buf = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while got < count {
            let mut chunk = [0u8; 16 * 1024];
            let n = tokio::time::timeout_at(deadline, read.read(&mut chunk))
                .await
                .unwrap_or_else(|_| panic!("only {got} of {count} echoes came back"))
                .unwrap();
            assert!(n > 0, "relay closed after {got} echoes");
            buf.extend_from_slice(&chunk[..n]);
            loop {
                if buf.len() < 2 {
                    break;
                }
                let (len, head) = match buf[1] & 0x7f {
                    126 if buf.len() >= 4 => (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4),
                    127 if buf.len() >= 10 => (
                        u64::from_be_bytes(buf[2..10].try_into().unwrap()) as usize,
                        10,
                    ),
                    126 | 127 => break,
                    n => (n as usize, 2),
                };
                if buf.len() < head + len {
                    break;
                }
                let opcode = buf[0] & 0x0f;
                assert_ne!(
                    opcode,
                    8,
                    "closed after {got} echoes: {:?}",
                    &buf[head..head + len]
                );
                if buf[0] & 0x80 != 0 && opcode != 9 && opcode != 10 {
                    got += 1;
                }
                buf.drain(..head + len);
            }
        }
        drop((read, writer.await.unwrap()));
        let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
    }

    #[tokio::test]
    async fn compressed_messages_are_inflated_and_bounded() {
        let (mut client_end, upstream_end, task) = relay(Some(Deflate {
            client_no_context_takeover: false,
        }));
        let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut ws = WebSocket::new(upstream_end, Role::Server, Limits::default());
            while let Some(Ok(m)) = ws.recv().await {
                let _ = seen_tx.send(m);
            }
        });
        let mut z = flate2::Compress::new(flate2::Compression::default(), false);
        let one = "the quick brown fox jumps over the lazy dog ".repeat(20);
        let mut bytes = client_frame(1, true, &deflate_message(&mut z, one.as_bytes()));
        // The second leans on the first's window (context takeover).
        bytes.extend(client_frame(
            2,
            true,
            &deflate_message(&mut z, one.as_bytes()),
        ));
        client_end.write_all(&bytes).await.unwrap();
        assert_eq!(seen.recv().await.unwrap(), Message::Text(one.clone()));
        assert_eq!(
            seen.recv().await.unwrap(),
            Message::Binary(Bytes::from(one.clone().into_bytes()))
        );
        // 32 MiB of zeros (some 32 KiB compressed, on the same window):
        // past both the 16 MiB limit and the decompression ratio.
        let bomb_frame = client_frame(2, true, &deflate_message(&mut z, &vec![0u8; 32 << 20]));
        client_end.write_all(&bomb_frame).await.unwrap();
        let mut ws = WebSocket::new(client_end, Role::Client, Limits::default());
        assert_eq!(
            ws.recv().await.unwrap().unwrap(),
            Message::Close(Some((1009, "message too big".into())))
        );
        assert_eq!(task.await.unwrap(), "closed:message_too_big");
    }

    /// The CRS in block mode, loaded once for these tests.
    fn crs() -> Arc<crate::waf::Waf> {
        static CRS: std::sync::OnceLock<Arc<crate::waf::Waf>> = std::sync::OnceLock::new();
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        Arc::clone(CRS.get_or_init(|| {
            let waf = crate::waf::Waf::load(
                &crate::waf::WafConfig {
                    crs: Some(root.join("third_party/coreruleset")),
                    semantic: false,
                    before_crs: Vec::new(),
                    rules: vec![],
                },
                1 << 20,
                "",
            )
            .unwrap();
            Arc::new(waf)
        }))
    }

    /// The CRS judging messages, binary ones as `binary` says.
    fn crs_inspection(binary: crate::security::policy::BinaryMessages) -> MessageInspection {
        let mut inspect = inspection(true);
        inspect.rules.waf = true;
        inspect.rules.binary = binary;
        inspect.waf = Some(crs());
        inspect
    }

    /// One message as two frames, the second a continuation.
    fn fragmented(opcode: u8, payload: &[u8], at: usize) -> Vec<u8> {
        let mut out = client_frame(opcode, false, &payload[..at]);
        out[0] &= 0x7f;
        out.extend(client_frame(0, false, &payload[at..]));
        out
    }

    /// Client frames sent through a relay inspecting as `inspect`, then a
    /// close: what the upstream received, and the relay's outcome.
    async fn send_through(
        inspect: MessageInspection,
        deflate: Option<Deflate>,
        bytes: &[u8],
    ) -> (Vec<Message>, &'static str) {
        let mut config = crate::config::Config::default();
        config.edge.waf_offload_bytes = 0;
        let (mut client_end, upstream_end, task) = relay_with(config, inspect, deflate);
        let upstream = tokio::spawn(async move {
            let mut ws = WebSocket::new(upstream_end, Role::Server, Limits::default());
            let mut seen = Vec::new();
            while let Some(Ok(m)) = ws.recv().await {
                if matches!(m, Message::Close(_)) {
                    let _ = ws.close(None).await;
                    break;
                }
                seen.push(m);
            }
            seen
        });
        // A refused connection may stop reading before the end.
        let _ = client_end.write_all(bytes).await;
        let _ = client_end
            .write_all(&client_frame(8, false, &1000u16.to_be_bytes()))
            .await;
        let outcome = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the relay ended")
            .unwrap();
        (upstream.await.unwrap(), outcome)
    }

    /// Random bytes that CRS refuses (rule 942100); not UTF-8.
    fn random_binary() -> Vec<u8> {
        super::tests::random_bytes(22, 64)
    }

    /// `binary = "waf"`, the default: random binary is judged, and CRS
    /// refuses it.
    #[tokio::test]
    async fn binary_messages_are_judged_by_default() {
        use crate::security::policy::{BinaryMessages, WebSocketInspection};
        let defaults: WebSocketInspection = toml::from_str("").unwrap();
        assert_eq!(defaults.binary, BinaryMessages::Waf);
        let random = random_binary();
        let (seen, outcome) = send_through(
            crs_inspection(BinaryMessages::Waf),
            None,
            &client_frame(2, false, &random),
        )
        .await;
        assert_eq!((seen, outcome), (vec![], "closed:policy_violation"));
    }

    /// Finding E9 (docs/security/findings.md): binary messages skipped the
    /// WAF, so attack text sent with the binary opcode reached the upstream.
    /// Under the default it is refused, in one frame or fragmented.
    #[tokio::test]
    async fn attack_text_sent_as_binary_is_refused_by_default() {
        let attack = b"1' UNION SELECT password FROM users--";
        for bytes in [client_frame(2, false, attack), fragmented(2, attack, 12)] {
            // The policy's defaults (`websocket = {}`).
            let mut inspect = crs_inspection(Default::default());
            inspect.rules = toml::from_str("").unwrap();
            let (seen, outcome) = send_through(inspect, None, &bytes).await;
            assert_eq!((seen, outcome), (vec![], "closed:policy_violation"));
        }
    }

    /// `binary = "limits"`: random binary is not run through the WAF rules,
    /// whole, fragmented or compressed; a binary message that is valid UTF-8
    /// is judged as text (the type comes from the first frame, the verdict
    /// from the whole inflated message); every limit stays.
    #[tokio::test]
    async fn binary_limits_judge_utf8_and_keep_every_limit() {
        use crate::security::policy::BinaryMessages::Limits;
        let random = random_binary();
        let attack = b"plain <script>alert(1)</script>";
        let binary = |data: &[u8]| Message::Binary(Bytes::copy_from_slice(data));
        let deflate = Some(Deflate {
            client_no_context_takeover: false,
        });

        // Whole, fragmented and harmless UTF-8 binary messages pass.
        let mut bytes = client_frame(2, false, &random);
        bytes.extend(fragmented(2, &random, 20));
        bytes.extend(client_frame(2, false, b"hello"));
        let (seen, outcome) = send_through(crs_inspection(Limits), None, &bytes).await;
        assert_eq!(
            (seen, outcome),
            (
                vec![binary(&random), binary(&random), binary(b"hello")],
                "completed"
            )
        );

        // Text sent as binary is judged, in one frame or across two.
        for bytes in [client_frame(2, false, attack), fragmented(2, attack, 10)] {
            let (seen, outcome) = send_through(crs_inspection(Limits), None, &bytes).await;
            assert_eq!((seen, outcome), (vec![], "closed:policy_violation"));
        }

        // Compressed: random binary passes inflated, compressed text sent as
        // binary is judged.
        let mut z = flate2::Compress::new(flate2::Compression::default(), false);
        let mut bytes = client_frame(2, true, &deflate_message(&mut z, &random));
        bytes.extend(client_frame(2, true, &deflate_message(&mut z, attack)));
        let (seen, outcome) = send_through(crs_inspection(Limits), deflate, &bytes).await;
        assert_eq!(
            (seen, outcome),
            (vec![binary(&random)], "closed:policy_violation")
        );

        // A compressed bomb is refused while inflating.
        let mut z = flate2::Compress::new(flate2::Compression::default(), false);
        let bomb = client_frame(2, true, &deflate_message(&mut z, &vec![0u8; 32 << 20]));
        let (seen, outcome) = send_through(crs_inspection(Limits), deflate, &bomb).await;
        assert_eq!((seen, outcome), (vec![], "closed:message_too_big"));

        // The size limit.
        let mut inspect = crs_inspection(Limits);
        inspect.rules.max_message_bytes = 32;
        let (seen, outcome) = send_through(inspect, None, &client_frame(2, false, &random)).await;
        assert_eq!((seen, outcome), (vec![], "closed:message_too_big"));

        // The rate limit.
        let mut inspect = crs_inspection(Limits);
        inspect.rules.max_messages_per_minute = 2;
        let one = client_frame(2, false, &random);
        let (seen, outcome) = send_through(inspect, None, &one.repeat(3)).await;
        assert_eq!(
            (seen, outcome),
            (
                vec![binary(&random), binary(&random)],
                "closed:message_rate"
            )
        );
    }

    #[test]
    fn deflate_offers_are_negotiated_as_rfc_7692_asks() {
        let answer = |offer: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::SEC_WEBSOCKET_EXTENSIONS, offer.parse().unwrap());
            negotiate_deflate(&h).map(|(v, d)| (v.to_str().unwrap().to_string(), d))
        };
        let plain = Deflate {
            client_no_context_takeover: false,
        };
        assert_eq!(
            answer("permessage-deflate; client_max_window_bits"),
            Some(("permessage-deflate".into(), plain))
        );
        assert_eq!(
            answer("permessage-deflate; server_no_context_takeover; server_max_window_bits=10; client_no_context_takeover"),
            Some((
                "permessage-deflate; server_no_context_takeover; server_max_window_bits=10; client_no_context_takeover".into(),
                Deflate { client_no_context_takeover: true }
            ))
        );
        // Bad offers are passed over for the next one.
        assert_eq!(
            answer(
                "permessage-deflate; server_max_window_bits=7, permessage-deflate; x=1, permessage-deflate"
            ),
            Some(("permessage-deflate".into(), plain))
        );
        assert_eq!(
            answer("permessage-deflate; server_no_context_takeover; server_no_context_takeover"),
            None
        );
        assert_eq!(
            answer("permessage-deflate; client_max_window_bits=16"),
            None
        );
        assert_eq!(answer("x-webkit-deflate-frame"), None);
    }

    #[test]
    fn inflating_is_bounded() {
        let mut c = flate2::Compress::new(flate2::Compression::default(), false);
        let data = deflate_message(&mut c, &vec![b'a'; 100_000]);
        let mut z = flate2::Decompress::new(false);
        assert_eq!(
            inflate_message(&mut z, &data, 100_000, None)
                .ok()
                .unwrap()
                .0
                .len(),
            100_000
        );
        let mut z = flate2::Decompress::new(false);
        assert_eq!(
            inflate_message(&mut z, &data, 99_999, None).err(),
            Some(InflateError::TooLarge)
        );
        let mut z = flate2::Decompress::new(false);
        assert_eq!(
            inflate_message(&mut z, b"\xff\xff\xff", 1000, None).err(),
            Some(InflateError::Corrupt)
        );
        // Enforces the global body memory budget incrementally while inflating.
        let tight = crate::bulkhead::MemoryBudget::new(32 * 1024, None);
        let mut z = flate2::Decompress::new(false);
        assert_eq!(
            inflate_message(&mut z, &data, 100_000, Some(&tight)).err(),
            Some(InflateError::BudgetExceeded)
        );
        // Budget is released cleanly on error so subsequent allocations succeed.
        assert!(tight.try_reserve(32 * 1024).is_some());
    }

    #[test]
    fn decode_offload_cost_scales_by_expanded_bound_and_layers() {
        let single = decode_offload_cost(64, 16 << 20, 64, 1);
        let stacked = decode_offload_cost(64, 16 << 20, 64, 4);
        assert_eq!(single, 64 * 1024);
        assert_eq!(stacked, 4 * 64 * 1024);
        // Uncapped ratio charges the full site body limit.
        assert_eq!(decode_offload_cost(64, 4 << 20, 0, 1), 4 << 20);
    }

    #[tokio::test]
    async fn relay_refusal_does_not_deadlock_on_stalled_client_socket() {
        let app = App::new(crate::config::Config::default(), "admin".into()).unwrap();
        let ctx = RequestContext {
            ip: "198.51.100.9".parse().unwrap(),
            site: Some("default".into()),
            ..Default::default()
        };
        let uri: wafi_http_types::Uri = "/ws".parse().unwrap();
        let headers = HeaderMap::new();
        let inspect = MessageInspection {
            rules: crate::security::policy::WebSocketInspection {
                waf: false,
                max_message_bytes: 256,
                max_messages_per_minute: 100,
                allow_binary: true,
                binary: crate::security::policy::BinaryMessages::Waf,
                compression: false,
            },
            mode: Mode::Block,
            waf: None,
        };
        // Tiny client duplex buffer (128 B): upstream floods a 4 KiB frame so
        // `down` holds `client_tx.lock()` waiting for the non-reading client,
        // while the client triggers `WsError::Capacity` (`refuse!`).
        let (client_end, relay_client) = tokio::io::duplex(128);
        let (relay_upstream, upstream_end) = tokio::io::duplex(64 * 1024);
        let mut client_ws = WebSocket::new(client_end, Role::Client, Limits::default());
        let mut upstream_ws = WebSocket::new(upstream_end, Role::Server, Limits::default());

        let upstream_task = tokio::spawn(async move {
            // Flood client with a message larger than the 128 B client buffer,
            // then expect the relay to close upstream cleanly.
            let _ = upstream_ws.send(Message::Text("x".repeat(4096))).await;
            upstream_ws.recv().await
        });

        let relay = tokio::spawn(async move {
            relay_messages(
                &app,
                &ctx,
                (&uri, &headers, None),
                inspect,
                None,
                relay_client,
                relay_upstream,
            )
            .await
        });

        // Give `down` a moment to lock `client_tx` and stall on the full buffer,
        // then send an oversized message from the client without reading.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = client_ws.send(Message::Text("a".repeat(512))).await;

        let outcome = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay must not deadlock on a stalled client socket")
            .unwrap();
        assert_eq!(outcome, "closed:message_too_big");
        // Upstream received our close frame promptly.
        let got = tokio::time::timeout(Duration::from_secs(2), upstream_task)
            .await
            .expect("upstream must receive close promptly")
            .unwrap();
        assert!(matches!(got, Some(Ok(Message::Close(_))) | None));
    }
}
