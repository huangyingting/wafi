//! `forward_auth`: an external authentication service decides on every
//! request to a site before it reaches the upstream (Caddy's
//! `forward_auth`, Traefik's ForwardAuth, nginx's `auth_request`). It runs
//! before the body is read, so unauthenticated requests cost no body
//! inspection.

use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use wafi_common::future::StreamExt;
use wafi_http::Body;
use wafi_http::router::Response;
use wafi_http_types::{HeaderMap, HeaderName, HeaderValue, Method, Uri, header};

use crate::App;
use crate::config::ForwardAuth;

/// Largest answer passed on to a refused client (a login page, say).
const MAX_DENIAL_BODY: usize = 64 * 1024;

/// The caller the service's answer named.
#[derive(Debug, PartialEq, Eq)]
pub struct Caller {
    pub id: String,
    pub scopes: Vec<String>,
}

/// The answer's `principal_header`: one value, not empty, at most 256 bytes
/// of visible ASCII and spaces; with the scopes of `scopes_header`.
fn caller(auth: &ForwardAuth, answer: &HeaderMap) -> Option<Caller> {
    let mut values = answer.get_all(auth.principal_header.as_deref()?).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let id = value.to_str().ok()?.trim();
    if id.is_empty() || id.len() > 256 {
        return None;
    }
    let scopes = auth.scopes_header.as_deref().map_or_else(Vec::new, |name| {
        answer
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split([' ', ',']))
            .filter(|s| !s.is_empty())
            .take(256)
            .map(str::to_owned)
            .collect()
    });
    Some(Caller {
        id: id.to_owned(),
        scopes,
    })
}

pub enum Decision {
    /// Go on; these headers (from `copy_headers`) go to the upstream, and
    /// the caller is who `principal_header` named.
    Allow(HeaderMap, Option<Caller>),
    /// The service's answer, for the client.
    Deny(Response),
}

/// Whether `raw_path` needs no authentication (see [`crate::paths::under_any`]).
pub fn excluded(auth: &ForwardAuth, raw_path: &str) -> bool {
    crate::paths::under_any(&auth.exclude_paths, raw_path)
}

/// What the service answered when it was asked in the edge guard (a
/// `principal_header` is set): dispatch applies it without asking again.
#[derive(Clone)]
pub struct Answered(pub HeaderMap);

/// Remove the headers only the service may set, in any spelling: a client
/// must not pass as a signed-in user by sending them.
pub fn strip_identity(auth: &ForwardAuth, headers: &mut HeaderMap) {
    for name in auth
        .copy_headers
        .iter()
        .chain(&auth.principal_header)
        .chain(&auth.scopes_header)
    {
        crate::identity_headers::remove_spellings(headers, name);
    }
}

/// Build the canonical `X-Forwarded-Uri` matching the normalized path WaFi
/// evaluates and forwards upstream (including `%XX` decoding, `\\` -> `/`,
/// dot-segment resolution, `;` matrix-param stripping, and safe re-encoding),
/// so external `forward_auth` services cannot disagree with WaFi on path
/// boundaries.
pub(crate) fn canonical_forwarded_uri(uri: &Uri) -> String {
    let norm =
        crate::sites::encode_uri_path_bytes(&crate::security::policy::normalize_path(uri.path()));
    match uri.query() {
        Some(q) => format!("{norm}?{q}"),
        None => norm,
    }
}

/// Ask the service about a request.
pub async fn check(
    app: &App,
    auth: &ForwardAuth,
    (method, uri, incoming): (&Method, &Uri, &HeaderMap),
    host: &str,
    client: IpAddr,
) -> anyhow::Result<Decision> {
    let mut headers = crate::site_proxy::upstream_headers(app, incoming, client, host, false);
    for name in [
        header::HOST,
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::EXPECT,
    ] {
        headers.remove(name);
    }
    // The service is told these by the gateway alone.
    for name in ["x-forwarded-method", "x-forwarded-uri"] {
        crate::identity_headers::remove_spellings(&mut headers, name);
    }
    headers.insert(
        HeaderName::from_static("x-forwarded-method"),
        HeaderValue::from_str(method.as_str())?,
    );
    let forwarded_uri = canonical_forwarded_uri(uri);
    headers.insert(
        HeaderName::from_static("x-forwarded-uri"),
        HeaderValue::from_str(&forwarded_uri)?,
    );
    let response = app
        .proxy_client
        .get(&auth.url)
        .headers(headers)
        .timeout(Duration::from_millis(auth.timeout_ms))
        .send()
        .await
        .context("forward_auth request")?;
    let status = response.status();
    if status.is_success() {
        let mut copied = HeaderMap::new();
        for name in &auth.copy_headers {
            let name = HeaderName::from_bytes(name.as_bytes())?;
            for value in response.headers().get_all(&name) {
                copied.append(name.clone(), value.clone());
            }
        }
        return Ok(Decision::Allow(copied, caller(auth, response.headers())));
    }
    let mut out = Response::builder().status(status);
    for (name, value) in response.headers() {
        if crate::site_proxy::HOP_BY_HOP.contains(&name.as_str()) || name == header::CONTENT_LENGTH
        {
            continue;
        }
        out = out.header(name, value);
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("forward_auth answer")?;
        if body.len() + chunk.len() > MAX_DENIAL_BODY {
            bail!("forward_auth answer larger than {MAX_DENIAL_BODY} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Decision::Deny(out.body(Body::from(body))?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_forwarded_uri_eliminates_path_differentials() {
        for (raw, expected) in [
            ("/admin", "/admin"),
            ("/admin?tab=users", "/admin?tab=users"),
            ("/public/../admin?x=1", "/admin?x=1"),
            ("/public/..;/admin", "/admin"),
            ("/admin;jsessionid=abc", "/admin"),
            ("/%61dmin", "/admin"),
            ("/api//v1/./items", "/api/v1/items"),
            ("/files/my%20doc.pdf", "/files/my%20doc.pdf"),
            ("/files/a%3Fb?k=v", "/files/a%3Fb?k=v"),
        ] {
            let uri: Uri = raw.parse().unwrap();
            assert_eq!(canonical_forwarded_uri(&uri), expected, "for {raw}");
        }
    }
}
