//! What a request to an upstream carries: what a client may not pass on,
//! the gateway's forwarding headers, credentials, origin signature and
//! request target; and the checks of a WebSocket upgrade's headers.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use wafi_http::router::Request;
use wafi_http_types::{HeaderMap, HeaderName, HeaderValue, header};

use super::WafWireHeaders;
use crate::App;
use crate::security::RequestContext;
use crate::security::leaked::LeakCheck;
use crate::sites::{ProxyRoute, Site};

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
pub(super) fn forwarded_prefix(headers: &mut HeaderMap, stripped: Option<&str>) {
    if let Some(v) = stripped.and_then(|p| HeaderValue::from_str(p).ok()) {
        headers.insert(HeaderName::from_static("x-forwarded-prefix"), v);
    }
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

/// Whether a client's header `n` must not reach a backend: a forwarding
/// header, or a `_` spelling of one or of the principal's headers (CGI,
/// WSGI, Rack and PHP read both spellings as one variable).
#[inline]
fn is_forwarding(n: &str) -> bool {
    let exact = match n.as_bytes().first().copied() {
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
        _ => return false,
    };
    exact || (n.as_bytes().contains(&b'_') && is_gateway_name(n))
}

/// Whether `n`, in either spelling, is a header only the gateway sends to a
/// backend on any site: a forwarding header or the principal's.
#[cold]
fn is_gateway_name(n: &str) -> bool {
    FORWARDING
        .iter()
        .chain(&[
            crate::ext::PRINCIPAL_HEADER,
            crate::ext::PRINCIPAL_NAME_HEADER,
        ])
        .any(|name| crate::identity_headers::same_name(n.as_bytes(), name.as_bytes()))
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
/// The mark of a leaked password (`mark`, `account.leaked_passwords`) is
/// the gateway's alone too.
/// A [`WafWireHeaders`] snapshot is kept beforehand whenever deferred WAF
/// body or response inspection still needs the original wire headers.
pub(crate) fn strip_client_headers_for_dispatch(
    req: &mut Request,
    site: &Arc<Site>,
    mark: Option<&Arc<LeakCheck>>,
    preserve_for_waf: impl FnOnce(&Request) -> bool,
) {
    strip_client_trailers(req, site, mark);
    let extras = has_connection_extras(req.headers());
    let identity =
        crate::identity_headers::any_untrusted(req.headers(), &site.trusted_identity_headers);
    let marked = mark.filter(|m| m.marked(req.headers()));
    if !extras && !identity && marked.is_none() {
        return;
    }
    if req.extensions().get::<WafWireHeaders>().is_none() && preserve_for_waf(req) {
        let wire = req.headers().clone();
        req.extensions_mut().insert(WafWireHeaders(wire));
    }
    strip_client_headers(req.headers_mut(), site, mark);
}

/// The headers' part of [`strip_client_headers_for_dispatch`], also for the
/// copy a service asked before dispatch is shown.
pub(crate) fn strip_client_headers(
    headers: &mut HeaderMap,
    site: &Site,
    mark: Option<&Arc<LeakCheck>>,
) {
    if has_connection_extras(headers) {
        strip_client_connection_headers(headers);
    }
    crate::identity_headers::strip_untrusted(headers, &site.trusted_identity_headers);
    if let Some(mark) = mark {
        mark.unmark(headers);
    }
}

/// Trailers follow the body, so they are filtered as it is read: the
/// untrusted identity names and those the gateway sets or removes
/// ([`strip_gateway_names`]). HTTP/2 passes
/// trailers on; HTTP/3 drops them today and is filtered all the same; an
/// HTTP/1.1 body yields none.
fn strip_client_trailers(req: &mut Request, site: &Arc<Site>, mark: Option<&Arc<LeakCheck>>) {
    use wafi_http_types::Version;
    use wafi_http_types::body::Body as _;
    if !matches!(req.version(), Version::HTTP_2 | Version::HTTP_3) || req.body().is_end_stream() {
        return;
    }
    let site = Arc::clone(site);
    let mark = mark.cloned();
    let body = std::mem::take(req.body_mut());
    *req.body_mut() = body.map_trailers(move |trailers| {
        crate::identity_headers::strip_untrusted(trailers, &site.trusted_identity_headers);
        strip_gateway_names(&site, trailers);
        if let Some(mark) = &mark {
            mark.unmark(trailers);
        }
    });
}

/// Remove, in any spelling, every name the gateway sets or removes for a
/// backend of `site`.
fn strip_gateway_names(site: &Site, trailers: &mut HeaderMap) {
    let found: Vec<HeaderName> = trailers
        .keys()
        .filter(|n| is_gateway_name(n.as_str()))
        .cloned()
        .collect();
    for name in &found {
        trailers.remove(name);
    }
    if let Some(auth) = &site.forward_auth {
        crate::forward_auth::strip_identity(auth, trailers);
    }
    if let Some(origin) = &site.origin_auth {
        crate::identity_headers::remove_spellings(trailers, origin.header.as_str());
    }
    site.rules.headers.request.drop_spellings(trailers);
    for route in &site.routes {
        if let Some(auth) = &route.auth {
            crate::identity_headers::remove_spellings(trailers, auth.header().as_str());
        }
        route.headers.request.drop_spellings(trailers);
    }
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
pub(super) fn prepare_upstream_headers_in_place(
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
pub(super) fn strip_hop_by_hop(headers: &mut HeaderMap) {
    crate::upstream_pool::strip_hop_by_hop(headers);
}

pub(super) fn has_connection_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
}

/// True only when `Upgrade` contains at least one token and *every* token is
/// `websocket` (rejects multi-protocol smuggling like `Upgrade: websocket, h2c`).
pub(super) fn is_strict_websocket_upgrade(headers: &HeaderMap) -> bool {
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
pub(super) fn extract_websocket_key(headers: &HeaderMap) -> Option<&str> {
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

pub(super) fn is_websocket(req: &Request) -> bool {
    req.method() == wafi_http_types::Method::GET
        && has_connection_upgrade(req.headers())
        && is_strict_websocket_upgrade(req.headers())
        && extract_websocket_key(req.headers()).is_some()
}

/// The route's `upstream_auth` in the headers of a request (`method` to
/// `url`), in place of the client's. False: the credentials could not be
/// had.
pub(super) async fn add_credentials(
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
                crate::identity_headers::remove_spellings(headers, name.as_str());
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
pub(super) fn prepare(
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
pub(super) fn client_span(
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
pub(super) fn sign_origin(site: &Site, headers: &mut HeaderMap, method: &str, target: &str) {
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
    crate::identity_headers::remove_spellings(headers, origin.header.as_str());
    headers.insert(origin.header.clone(), value);
}

/// The request target for an upstream from its pool: the base URL's path,
/// then the (possibly stripped) path and query. The client's own target is
/// reused when it is all of it.
pub(super) fn origin_form(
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

#[cfg(test)]
mod tests {
    use super::*;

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
            let underscored = h.replace('-', "_");
            assert!(is_forwarding(&underscored), "missing: {underscored}");
        }
        for h in ["x_wafi_principal", "x-wafi_principal-name"] {
            assert!(is_forwarding(h), "missing: {h}");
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
            "x_request_id",
            "x_forwarded_fors",
            // The gateway's own, set before these are filtered.
            "x-wafi-principal",
            "x-wafi-principal-name",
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
